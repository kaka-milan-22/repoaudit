"""Preserve native severity and correlate adapter observations at package granularity."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any, cast
from urllib.parse import quote

from cvss import CVSS2, CVSS3, CVSS4  # type: ignore[import-untyped]
from cvss.exceptions import CVSSError  # type: ignore[import-untyped]

from .models import Advisory, Finding, Severity

LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def identity(a: Advisory) -> tuple[str, str, str, str]:
    eco = {
        "gomod": "go",
        "golang": "go",
        "rust": "cargo",
        "crates.io": "cargo",
        "node-pkg": "npm",
    }.get(a.ecosystem.lower(), a.ecosystem.lower())
    pkg = re.sub(r"[-_.]+", "-", a.package).lower() if eco == "pypi" else a.package
    version = a.version
    if eco == "go" and version.startswith("v"):
        number = r"(?:0|[1-9][0-9]*)"
        pre = rf"(?:{number}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
        if re.fullmatch(
            rf"v{number}\.{number}\.{number}(?:-{pre}(?:\.{pre})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
            version,
        ):
            version = version[1:]
    kind = {"go": "golang"}.get(eco, eco)
    purl = f"pkg:{kind}/{quote(pkg, safe='/')}@{quote(version, safe='.-')}"
    # Retain qualifiers/subpaths that distinguish artifacts (e.g. platform).
    suffix = re.search(r"[?#].*$", a.purl)
    return eco, pkg, version, purl + (suffix[0] if suffix else "")


def severity(native: str, vectors: list[str]) -> Severity:
    levels = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NEGLIGIBLE": "INFO"}
    name = levels.get(native.upper(), native.upper())
    candidates = [LEVELS.index(name)] if name in LEVELS else [0]
    for vector in vectors[:8]:
        try:
            if vector.startswith("CVSS:4.0/"):
                score = CVSS4(vector).scores()[0]
            elif vector.startswith("CVSS:3."):
                score = CVSS3(vector).scores()[0]
            elif vector.startswith("AV:"):
                score = CVSS2(vector).scores()[0]
            else:
                continue
            candidates.append(
                4
                if score >= 9
                else 3
                if score >= 7
                else 2
                if score >= 4
                else 1
                if score > 0
                else 0
            )
        except (CVSSError, ValueError, TypeError, KeyError):
            continue
    return cast(Severity, LEVELS[max(candidates)])


def observations(scanner: str, obj: Any) -> dict[tuple[str, str], list[Advisory]]:
    result: dict[tuple[str, str], list[Advisory]] = {}

    def add(
        path: str,
        id: str,
        pkg: str,
        ver: str,
        native: str,
        vectors: list[str],
        aliases: list[str],
        ecosystem: str,
        purl: str = "",
        raw: dict[str, Any] | None = None,
    ) -> None:
        record = Advisory(
            ecosystem={
                "rust": "cargo",
                "crates.io": "cargo",
                "node-pkg": "npm",
                "pypi": "pypi",
            }.get(ecosystem.lower(), ecosystem.lower()),
            purl=purl,
            scanner=scanner,
            id=id,
            package=pkg,
            version=ver,
            aliases=aliases,
            native_severity=native or "Unknown",
            severity=severity(native, vectors),
        )
        raw = raw or {}
        (
            record.ecosystem,
            record.canonical_package,
            record.normalized_version,
            record.canonical_purl,
        ) = identity(record)
        record.provenance = {
            "record_sha256": hashlib.sha256(
                json.dumps(raw, sort_keys=True).encode()
            ).hexdigest(),
            "id": id,
            "scanner": scanner,
            "severity_vectors": vectors,
            "scanner_record": raw,
        }
        if scanner == "trivy":
            record.fixed_versions = [
                v.strip() for v in raw.get("FixedVersion", "").split(",") if v.strip()
            ]
            record.provenance["data_source"] = raw.get("DataSource", {})
        else:
            record.provenance.update(
                modified=raw.get("modified"),
                database=raw.get("database_specific", {}).get("url"),
                affected=raw.get("affected", []),
                published=raw.get("published"),
            )
            for item in raw.get("affected", []):
                pack = item.get("package", {})
                if (
                    pack.get("name") != pkg
                    or pack.get("ecosystem", "").lower() != ecosystem.lower()
                ):
                    continue
                record.affected_imports.extend(
                    item.get("ecosystem_specific", {}).get("imports", [])
                )
                record.fixed_versions.extend(
                    ev["fixed"]
                    for rg in item.get("ranges", [])
                    for ev in rg.get("events", [])
                    if "fixed" in ev
                )
        result.setdefault(
            (path.removeprefix("/scan/").removeprefix("./"), id), []
        ).append(record)

    if scanner == "trivy":
        for target in obj.get("Results", []):
            for v in target.get("Vulnerabilities", []):
                add(
                    target["Target"],
                    v["VulnerabilityID"],
                    v.get("PkgName", ""),
                    v.get("InstalledVersion", ""),
                    v.get("Severity", ""),
                    [],
                    [],
                    str(target.get("Type", "")),
                    (v.get("PkgIdentifier") or {}).get("PURL", ""),
                    v,
                )
    if scanner == "osv-scanner":
        for target in obj["results"]:
            for row in target["packages"]:
                pkg = row.get("package", {})
                for v in row.get("vulnerabilities", []):
                    add(
                        target["source"]["path"],
                        v["id"],
                        pkg.get("name", ""),
                        pkg.get("version", ""),
                        (v.get("database_specific") or {}).get("severity", "") or "",
                        [
                            s["score"]
                            for s in v.get("severity", [])
                            if isinstance(s.get("score"), str)
                        ],
                        v.get("aliases", []),
                        str(pkg.get("ecosystem", "")),
                        pkg.get("purl", ""),
                        v,
                    )
    return result


def correlate(findings: list[Finding]) -> list[Finding]:
    # Union overlapping alias sets, including late bridge observations.
    parent = list(range(len(findings)))

    def root(i: int) -> int:
        while i != parent[i]:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    index: dict[tuple[str, ...], int] = {}
    for i, f in enumerate(findings):
        for a in f.advisories:
            if not a.package or not a.version or not a.ecosystem:
                continue
            for alias in [a.id, *a.aliases]:
                if not alias:
                    continue
                eco, pkg, ver, purl = identity(a)
                key: tuple[str, ...]
                if eco == "npm":
                    # OSV labels public npm records; Trivy omits that provenance qualifier.
                    # Match only at the same lockfile, retaining all original PURLs.
                    key = (
                        eco,
                        pkg,
                        ver,
                        purl.removesuffix("?source=PUBLIC_REGISTRY"),
                        f.evidence.file,
                        alias,
                    )
                else:
                    key = (eco, pkg, ver, purl, alias)
                if key in index:
                    parent[root(i)] = root(index[key])
                index[key] = i
    merged: dict[int, Finding] = {}
    for i, f in enumerate(findings):
        k = root(i)
        if k not in merged:
            merged[k] = f.model_copy(deep=True) if f.advisories else f
        else:
            base = merged[k]
            base.advisories.extend(a for a in f.advisories if a not in base.advisories)
            if LEVELS.index(f.severity) > LEVELS.index(base.severity):
                base.severity = f.severity
    for finding in merged.values():
        if finding.advisories:
            ids = sorted({i for a in finding.advisories for i in (a.id, *a.aliases)})
            finding.effective_exposure.update(
                advisory_ids=ids, canonical_advisory=ids[0]
            )
    return list(merged.values())


def exposure(files: Mapping[str, str], findings: list[Finding]) -> None:
    locked: dict[str, set[tuple[str, str]]] = {}
    declarations: dict[str, set[str]] = {}
    direct: set[tuple[str, str, str]] = set()
    indirect: set[tuple[str, str, str]] = set()
    roles: dict[tuple[str, str, str], set[str]] = {}
    conditions: dict[str, set[str]] = {}

    for name, source in files.items():
        leaf = PurePosixPath(name).name
        try:
            if leaf == "Cargo.lock":
                locked[name] = {
                    (row["name"], row["version"])
                    for row in tomllib.loads(source).get("package", [])
                    if isinstance(row, dict)
                }
                rows = tomllib.loads(source).get("package", [])
                versions: dict[str, set[str]] = {}
                for package, version in locked[name]:
                    versions.setdefault(package, set()).add(version)
                for row in rows:
                    for edge in row.get("dependencies", []):
                        parts = edge.split()
                        if not parts:
                            continue
                        candidates = (
                            {parts[1]}
                            if len(parts) > 1
                            else versions.get(parts[0], set())
                        )
                        if len(candidates) != 1:
                            continue
                        identity = (name, parts[0], next(iter(candidates)))
                        (indirect if row.get("source") else direct).add(identity)
            elif leaf == "package-lock.json":
                packages = json.loads(source)["packages"]
                locked[name] = {
                    (
                        row.get("name") or path.split("node_modules/")[-1],
                        row.get("version", ""),
                    )
                    for path, row in packages.items()
                    if isinstance(row, dict)
                }
                root = packages.get("", {})
                for path, row in packages.items():
                    if not path or not isinstance(row, dict):
                        continue
                    pkg = row.get("name") or path.split("node_modules/")[-1]
                    k = (name, pkg, row.get("version", ""))
                    groups = [
                        g
                        for g in (
                            "dependencies",
                            "devDependencies",
                            "optionalDependencies",
                        )
                        if pkg in root.get(g, {})
                    ]
                    if path == "node_modules/" + pkg and groups:
                        direct.add(k)
                    else:
                        indirect.add(k)
                    roles.setdefault(k, set()).update(
                        groups or (["dev-only lock entry"] if row.get("dev") else [])
                    )
            elif leaf == "Cargo.toml":
                manifest = tomllib.loads(source)
                for target, sections in manifest.get("target", {}).items():
                    for section_name in (
                        "dependencies",
                        "dev-dependencies",
                        "build-dependencies",
                    ):
                        for dep, spec in sections.get(section_name, {}).items():
                            actual = (
                                spec.get("package", dep)
                                if isinstance(spec, dict)
                                else dep
                            )
                            if isinstance(actual, str):
                                conditions.setdefault(actual, set()).add(
                                    name + "#" + target + "." + section_name
                                )
                for section in (
                    "dependencies",
                    "dev-dependencies",
                    "build-dependencies",
                ):
                    for dep, spec in manifest.get(section, {}).items():
                        actual = (
                            spec.get("package", dep) if isinstance(spec, dict) else dep
                        )
                        if (
                            isinstance(actual, str)
                            and isinstance(spec, dict)
                            and spec.get("optional")
                        ):
                            conditions.setdefault(actual, set()).add(
                                name + "#optional:" + dep
                            )
                        if isinstance(actual, str):
                            declarations.setdefault(actual, set()).add(
                                name + "#" + section
                            )
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
            continue
    for f in findings:
        if not f.advisories:
            continue
        a = f.advisories[0]
        pinned = (a.package, a.version) in locked.get(f.evidence.file, set())
        key = (f.evidence.file, a.package, a.version)
        f.effective_exposure = {
            **f.effective_exposure,
            "dependency_relationship": "DIRECT_AND_TRANSITIVE"
            if key in direct and key in indirect
            else "DIRECT"
            if key in direct
            else "TRANSITIVE"
            if key in indirect
            else "UNKNOWN",
            "relationship_scope": "Cargo local-package edges or npm lock root; release profile unverified",
            "lock_roles": sorted(roles.get(key, set())),
            "manifest_conditions": sorted(conditions.get(a.package, set()))[:40]
            if a.ecosystem in {"cargo", ""}
            else [],
            "version_status": "AFFECTED_VERSION_CONFIRMED"
            if pinned
            else "REACHABILITY_UNKNOWN",
            "reachability": "REACHABILITY_UNKNOWN",
            "official_severity": f.severity
            if any(
                x.native_severity.upper() not in {"", "UNKNOWN", "NONE"}
                or x.provenance.get("severity_vectors")
                for x in f.advisories
            )
            else "UNKNOWN",
            "effective_exposure": "UNDETERMINED",
            "matching_manifest_declarations": sorted(
                declarations.get(a.package, set())
            )[:40]
            if f.evidence.file.endswith("Cargo.lock")
            else [],
            "production_inclusion": "UNKNOWN",
            "enabled_features": "UNKNOWN",
            "operating_system": "UNKNOWN",
            "vulnerable_function_called": "UNKNOWN",
        }

    from .go_exposure import analyze_go

    analyze_go(files, findings)

    from .npm_scope import scope

    scope(files, findings)
