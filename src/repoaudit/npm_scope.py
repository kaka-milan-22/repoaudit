"""Resolve npm lockfile installation paths without loading npm or running scripts."""

import json
import re
from collections import deque
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from .models import Finding

GROUPS = {
    "dependencies": "PRODUCTION",
    "devDependencies": "DEVELOPMENT",
    "optionalDependencies": "OPTIONAL",
    "peerDependencies": "PRODUCTION",
}


def document(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except (ValueError, RecursionError):
        return {}


def scope(files: Mapping[str, str], findings: list[Finding]) -> None:
    manifests: dict[str, list[Finding]] = {}
    for f in findings:
        if f.advisories and f.advisories[0].ecosystem == "npm":
            manifests.setdefault(f.evidence.file, []).append(f)
    for lock, hits in manifests.items():
        classify_lock(files, lock, hits)


def classify_lock(files: Mapping[str, str], lock: str, hits: list[Finding]) -> None:
    rows = document(files.get(lock, "")).get("packages", {})
    if not isinstance(rows, dict):
        rows = {}
    rows = {p: r for p, r in rows.items() if isinstance(r, dict)}
    directory = PurePosixPath(lock).parent
    root_name = str(directory / "package.json")
    manifest = document(files.get(root_name, ""))
    # Entries addressed by workspace symlinks have their own resolution base.
    workspaces = {
        r["resolved"]
        for r in rows.values()
        if r.get("link") is True
        and isinstance(r.get("resolved"), str)
        and r["resolved"] in rows
    }
    evidence: dict[str, dict[str, tuple[str, ...]]] = {}
    relationships: dict[str, set[str]] = {}
    witnesses: dict[str, dict[str, str]] = {}
    queue: deque[tuple[str, str, tuple[str, ...], str]] = deque()

    def resolve(parent: str, dep: str) -> str | None:
        for base in [PurePosixPath(parent), *PurePosixPath(parent).parents]:
            path = str(base / "node_modules" / dep)
            if path in rows:
                row = rows[path]
                return row.get("resolved") if row.get("link") else path
        return None

    def enqueue(
        target: str,
        role: str,
        trail: tuple[str, ...],
        proof: str,
        relationship: str,
    ) -> None:
        relationships.setdefault(target, set()).add(relationship)
        if role not in evidence.setdefault(target, {}):
            evidence[target][role] = trail
            witnesses.setdefault(target, {})[role] = proof
            queue.append((target, role, trail, proof))

    manifest_refs: dict[str, set[str]] = {}
    for base in ["", *sorted(workspaces)]:
        man_name = str(directory / base / "package.json")
        man = manifest if not base else document(files.get(man_name, ""))
        row = rows.get(base, {})
        for group, role in GROUPS.items():
            declared = row.get(group, {})
            if not isinstance(declared, dict):
                continue
            for dep in declared:
                target = resolve(base, dep)
                if not isinstance(target, str) or target not in rows:
                    continue
                declared_manifest = man.get(group, {})
                if isinstance(declared_manifest, dict) and dep in declared_manifest:
                    manifest_refs.setdefault(target, set()).add(
                        f"{man_name}#{group}/{dep}"
                    )
                proof = f"{lock}#packages/{base}/{group}/{dep}"
                trail: tuple[str, ...] = (base or ".", target)
                enqueue(target, role, trail, proof, "DIRECT")
                bins = rows[target].get("bin", {})
                commands = (
                    list(bins)
                    if isinstance(bins, dict)
                    else [dep.split("/")[-1]]
                    if isinstance(bins, str)
                    else []
                )
                scripts = man.get("scripts", {})
                if not isinstance(scripts, dict):
                    continue
                for script, cmd in scripts.items():
                    if not isinstance(cmd, str):
                        continue
                    # Accept only literal command positions, never package names in arguments.
                    tokens = re.findall(r"(?:^|&&|\|\||;)\s*([\w.-]+)(?=\s|$)", cmd)
                    if not set(tokens).intersection(commands):
                        continue
                    if script in {
                        "build",
                        "prebuild",
                        "postbuild",
                        "prepare",
                        "prepack",
                    }:
                        enqueue(
                            target,
                            "BUILD_TIME",
                            trail,
                            f"{man_name}#scripts/{script}",
                            "DIRECT",
                        )
                    if script not in {
                        "test",
                        "pretest",
                        "posttest",
                        "build",
                        "prebuild",
                        "postbuild",
                        "prepare",
                        "prepack",
                    }:
                        enqueue(
                            target,
                            "OTHER_COMMAND",
                            trail,
                            f"{man_name}#scripts/{script}",
                            "DIRECT",
                        )
                    if (
                        script in {"test", "pretest", "posttest"}
                        and role == "DEVELOPMENT"
                    ):
                        enqueue(
                            target,
                            "TEST_COMMAND",
                            trail,
                            f"{man_name}#scripts/test",
                            "DIRECT",
                        )
    graph_limited = False
    while queue:
        parent, role, trail, proof = queue.popleft()
        if len(trail) >= 48:
            graph_limited = True
            continue
        row = rows[parent]
        for group in ("dependencies", "peerDependencies", "optionalDependencies"):
            deps = row.get(group, {})
            if not isinstance(deps, dict):
                continue
            for dep in deps:
                target = resolve(parent, dep)
                if isinstance(target, str) and target in rows:
                    enqueue(target, role, (*trail, target), proof, "TRANSITIVE")
                    if group == "optionalDependencies":
                        enqueue(
                            target,
                            "OPTIONAL",
                            (*trail, target),
                            proof,
                            "TRANSITIVE",
                        )
    by_identity: dict[tuple[str, str], list[str]] = {}
    for path, row in rows.items():
        pkg = row.get("name") or path.split("node_modules/")[-1]
        ver = row.get("version")
        if isinstance(pkg, str) and isinstance(ver, str):
            by_identity.setdefault((pkg, ver), []).append(path)
    for f in hits:
        a = f.advisories[0]
        instances = []
        roles = set()
        relation = set()
        for path in by_identity.get((a.package, a.version), []):
            row = rows[path]
            paths = evidence.get(path, {})
            labels = set(paths) - {"TEST_COMMAND", "OTHER_COMMAND"}
            flags = {
                k: row[k]
                for k in (
                    "dev",
                    "optional",
                    "devOptional",
                    "os",
                    "cpu",
                    "hasInstallScript",
                )
                if k in row
            }
            if row.get("dev") is True:
                labels.add("DEVELOPMENT")
            if row.get("optional") is True:
                labels.add("OPTIONAL")
            if row.get("os") or row.get("cpu"):
                labels.add("PLATFORM_SPECIFIC")
            # devOptional alone does not establish which path installed this instance.
            roles.update(labels)
            relation.update(relationships.get(path, set()))
            instances.append(
                {
                    "lockfile": lock,
                    "installation_path": path,
                    "manifest_evidence": sorted(manifest_refs.get(path, set())),
                    "observed_script_scope": "TEST_ONLY"
                    if "TEST_COMMAND" in paths
                    and not (
                        {"BUILD_TIME", "PRODUCTION", "OTHER_COMMAND"} & paths.keys()
                    )
                    else "UNKNOWN",
                    "flags": flags,
                    "scope": sorted(labels or {"UNKNOWN"}),
                    "paths": paths,
                    "root_evidence": witnesses.get(path, {}),
                }
            )
        f.effective_exposure.update(
            graph_depth_limit_reached=graph_limited,
            dependency_scope=sorted(roles or {"UNKNOWN"}),
            dependency_instances=instances,
            dependency_relationship="_AND_".join(sorted(relation)) or "UNKNOWN",
            development_exposure="UNDETERMINED",
            build_exposure="UNDETERMINED",
            runtime_exposure="UNDETERMINED",
            test_exposure="UNDETERMINED",
            artifact_inclusion="NOT_VERIFIED",
        )
