import ast
import hashlib
import json
import re
import tomllib
from collections import Counter
from importlib.resources import files
from pathlib import PurePosixPath

import yaml
from pydantic import BaseModel

from .acquisition import Snapshot
from .boundary_rules import inspect_file
from .coverage import endpoint_class, rank, rule_scope
from .flow import analyze_flows
from .models import Category, Check, Evidence, Finding, Level, Report, Severity


class Rule(BaseModel):
    id: str
    category: Category
    title: str
    pattern: str
    severity: Severity = "INFO"


RULE_BYTES = files("repoaudit").joinpath("rules.yaml").read_bytes()
RULE_VERSION = hashlib.sha256(
    RULE_BYTES
    + files("repoaudit").joinpath("boundary_rules.py").read_bytes()
    + files("repoaudit").joinpath("lifecycle.py").read_bytes()
).hexdigest()
RULES = [
    (r, re.compile(r.pattern, re.MULTILINE))
    for item in yaml.safe_load(RULE_BYTES)
    if (r := Rule.model_validate(item))
]
DOMAIN = re.compile(
    r"(?i)\b(?:https?|wss?)://(?:[^\s/@<>\"']{1,100}@)?(\[[0-9a-f:]+\]|[a-z0-9](?:[.a-z0-9-]{0,251}[a-z0-9])?)(?=[:/?#\s`'\")\]}]|$)"
)
EXT = {
    ".py",
    ".js",
    ".cjs",
    ".mjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rs",
    ".sh",
    ".bash",
    ".zsh",
    ".swift",
    ".m",
    ".mm",
    ".html",
    ".htm",
    ".ps1",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
}


def evidence(name: str, line: int, value: str, indicator: str) -> Evidence:
    return Evidence(
        file=name,
        line=line,
        digest=hashlib.sha256(value.encode()).hexdigest(),
        indicator=indicator,
    )


def dependencies(name: str, value: str) -> list[str]:
    base = PurePosixPath(name).name
    if base == "package.json":
        obj = json.loads(value)
        return [
            f"{name} {k} {str(v) if re.fullmatch(r'[~^<>=*0-9. x|-]{1,60}', str(v)) else 'spec#' + hashlib.sha256(str(v).encode()).hexdigest()[:12]}"
            for group in ("dependencies", "devDependencies", "optionalDependencies")
            for k, v in obj.get(group, {}).items()
        ]
    if base in {"Cargo.toml", "pyproject.toml"}:
        obj = tomllib.loads(value)
        specs = (
            obj.get("dependencies", {})
            if base == "Cargo.toml"
            else {
                re.split(r"[ @<>=!~;\[]", x)[0]: x
                for x in obj.get("project", {}).get("dependencies", [])
            }
        )
        return [
            f"{name} {k} spec#{hashlib.sha256(str(v).encode()).hexdigest()[:12]}"
            for k, v in specs.items()
        ]
    return []


def analyze(
    s: Snapshot,
    level: Level,
    cache: dict[str, list[tuple[str, int]]] | None = None,
    *,
    flow_seconds: int = 75,
    flow_expressions: int = 2_000_000,
) -> Report:
    r = Report(
        repository=s.repository,
        commit_sha=s.commit,
        revision_kind=s.kind,
        configuration={"level": level, "rule_version": RULE_VERSION},
        skipped_files=s.skipped,
    )
    r.inventory = {
        "text_files": len(s.files),
        "text_bytes": s.size,
        "skipped": len(s.skipped),
    }
    r.metadata = {
        key: "Unknown"
        for key in (
            "created_at",
            "pushed_at",
            "archived",
            "commit_history",
            "contributors",
            "maintainer_changes",
            "release_history",
            "signed_commit",
            "signed_tag",
            "branch_protection",
            "anomalous_changes",
        )
    }
    r.metadata.update(s.metadata)
    r.metadata["text_budget"] = {
        "limit_bytes": s.text_budget,
        "accepted_bytes": s.size,
        "omitted_files": sum(
            reason == "text budget exceeded" for reason in s.skipped.values()
        ),
    }
    r.metadata.update(
        {
            "security_policy": any(
                n.lower() in {"security.md", ".github/security.md", "docs/security.md"}
                for n in s.files
            ),
            "licenses": sorted(
                n for n in s.files if "/" not in n and "license" in n.lower()
            ),
            "submodules": ".gitmodules" in s.files,
            "git_lfs": "filter=lfs" in s.files.get(".gitattributes", ""),
            "workflows": sorted(
                n for n in s.files if n.startswith(".github/workflows/")
            ),
            "release_binary": "Unverified",
        }
    )
    domains: set[str] = set()
    counts: Counter[str] = Counter()
    changes: dict[str, set[str]] = {
        k: set()
        for k in (
            "dependencies",
            "permissions",
            "install_scripts",
            "binaries",
            "cryptography",
            "updates",
            "sensitive_access",
            "pipeline",
        )
    }
    failures = 0
    rule_files = 0
    scope: dict[str, dict[str, str]] = {}
    r.metadata["static_rule_files"] = scope
    ast_nodes = 0
    trees: dict[str, ast.Module] = {}
    changes["binaries"].update(
        n for n, reason in s.skipped.items() if reason.startswith("binary")
    )
    domain_limit = False
    for name in sorted(s.files):
        value = s.files[name]
        visited_hosts: set[tuple[str, str]] = set()
        line_start = line_end = -1
        line_number = 0
        for endpoint in DOMAIN.finditer(value):
            host = endpoint[1].lower()
            if host not in domains and len(domains) >= 8192:
                domain_limit = True
                continue
            domains.add(host)
            citations = r.domain_evidence.setdefault(host, [])
            offset = endpoint.start()
            if offset >= line_end:
                line_number += value.count("\n", max(0, line_start), offset) + (
                    line_start < 0
                )
                line_start = value.rfind("\n", max(0, line_end), offset) + 1
                line_end = value.find("\n", offset)
                if line_end < 0:
                    line_end = len(value)
            nearby = value[
                max(line_start, offset - 360) : min(line_end, endpoint.end() + 120)
            ]
            kind = endpoint_class(name, nearby, value[max(0, offset - 360) : offset])
            if (host, kind) not in visited_hosts:
                visited_hosts.add((host, kind))
                citations.append(
                    evidence(
                        name,
                        line_number,
                        value[line_start:line_end].rstrip("\r"),
                        kind,
                    )
                )

                citations.sort(key=rank)
                del citations[4:]

        path = PurePosixPath(name)
        if level != "quick":
            inspect_file(name, value, r)
        status, reason = rule_scope(path, value, EXT)
        scope[name] = {"status": status, "reason": reason}
        if status != "ANALYZED":
            continue
        rule_files += 1
        if level != "quick":
            try:
                changes["dependencies"].update(dependencies(name, value))
            except (ValueError, TypeError, AttributeError, RecursionError):
                failures += 1
        if path.suffix == ".py" and level != "quick":
            try:
                if len(value) > 256 << 10 or ast_nodes >= 300_000:
                    raise ValueError("AST budget")
                tree = ast.parse(value)
                ast_nodes += sum(1 for _ in ast.walk(tree))
                if ast_nodes <= 300_000:
                    trees[name] = tree
                else:
                    raise ValueError("AST budget")
            except (SyntaxError, RecursionError, ValueError):
                failures += 1
        rules = [
            (rule, pattern)
            for rule, pattern in RULES
            if (rule.id != "RA-ACTION" or name.startswith(".github/workflows/"))
            and (rule.id != "RA-LIFECYCLE" or path.name == "package.json")
        ]
        hits = []
        # Search each file once per rule. Resolve line numbers only for matches.
        digest = hashlib.sha256(
            (
                name
                + "\0"
                + (s.digests.get(name) or hashlib.sha256(value.encode()).hexdigest())
            ).encode()
        ).hexdigest()
        # Cache offsets are hints. Missing or invalid entries cannot suppress a rule.
        previous = dict(cache.get(digest, [])) if cache is not None else {}
        for rule, pattern in rules:
            if rule.id == "RA-LIFECYCLE":
                from .lifecycle import hook_offset

                location = hook_offset(value)
                if location is not None:
                    hits.append((rule, location))
                continue
            cached_offset = previous.get(rule.id)
            match = (
                pattern.match(value, cached_offset)
                if isinstance(cached_offset, int) and 0 <= cached_offset < len(value)
                else None
            )
            if match is None:
                match = pattern.search(value)
            if (
                match
                and rule.id == "RA-PERSIST"
                and path.suffix == ".go"
                and len(value.encode()) <= 256 << 10
            ):
                from .review_context import syntax

                raw = value.encode()
                ranges = [
                    (node.start_byte, node.end_byte)
                    for node in syntax(".go", value).root_node.named_children
                    if node.type in {"import_declaration", "package_clause"}
                ]
                # Translate only the small declaration spans from byte offsets to character offsets.
                spans = []
                cursor = chars = 0
                for start_byte, end_byte in ranges:
                    chars += len(raw[cursor:start_byte].decode())
                    end = chars + len(raw[start_byte:end_byte].decode())
                    spans.append((chars, end))
                    cursor, chars = end_byte, end
                pos = 0
                for left, right in spans:
                    match = pattern.search(value, pos)
                    if match is None or match.start() < left:
                        break
                    if match.start() < right:
                        pos = right
                match = pattern.search(value, pos)
            if match:
                hits.append((rule, match.start()))
        if cache is not None:
            cache[digest] = [(rule.id, offset) for rule, offset in hits]
        if path.name == "build.rs":
            hits.append(
                (
                    Rule(
                        id="RA-RUSTBUILD",
                        category="Supply Chain",
                        title="Rust build script",
                        pattern="",
                    ),
                    0,
                )
            )
        if path.name == "package.json" and not any(
            str(path.with_name(lock)) in s.files
            for lock in (
                "package-lock.json",
                "npm-shrinkwrap.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "bun.lock",
            )
        ):
            hits.append(
                (
                    Rule(
                        id="RA-LOCK",
                        category="Supply Chain",
                        title="No sibling package lockfile",
                        pattern="",
                    ),
                    0,
                )
            )
        for rule, start in hits:
            number = value.count("\n", 0, start) + 1
            line = value[
                value.rfind("\n", 0, start) + 1 : value.find("\n", start)
                if "\n" in value[start:]
                else len(value)
            ]
            ev = evidence(name, number, line.rstrip("\r"), rule.title)
            classification = ""
            if rule.id == "RA-OBF":
                from .decoding import destination

                classification = destination(path.suffix, value, start)
            if rule.id == "RA-EXEC" and value.startswith(
                ("eval(", "exec(", "Invoke-Expression"), start
            ):
                classification = "DYNAMIC_CODE_EXECUTION"
            r.findings.append(
                Finding(
                    classification_basis=classification,
                    id=rule.id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence="HIGH",
                    title=rule.title,
                    evidence=ev,
                    recommendation="Inspect the cited operation, its caller and authorization boundary.",
                )
            )
            counts[rule.id] += 1
            group = {
                "RA-CRED": "sensitive_access",
                "RA-ENV": "sensitive_access",
                "RA-LIFECYCLE": "install_scripts",
                "RA-INSTALL": "install_scripts",
                "RA-TLS": "cryptography",
                "RA-UPDATE": "updates",
            }.get(rule.id)
            if group:
                changes[group].add(f"{name} {rule.id} {ev.digest[:16]}")
            if name.startswith(".github/workflows/") or rule.id in {
                "RA-RUSTBUILD",
                "RA-BUILD",
                "RA-ACTION",
            }:
                changes["pipeline"].add(f"{name} {rule.id} {ev.digest[:16]}")
        if name.startswith(".github/workflows/"):
            for m in re.finditer(
                r"(?m)^\s*([\w-]+):\s*(write|write-all|read-all)\s*$", value
            ):
                changes["permissions"].add(f"{name} {m[1]}={m[2]}")
    r.inventory["python_eligible"] = sum(n.endswith(".py") for n in s.files)
    r.inventory["rule_files"] = rule_files
    r.inventory["python_ast_files"] = len(trees)
    if domain_limit:
        r.checks.append(
            Check(
                name="endpoint inventory",
                status="FAILED",
                detail="hostname limit reached",
            )
        )
    r.domains = sorted(domains)
    r.changes = {k: sorted(v) for k, v in changes.items()}
    r.checks.append(
        Check(
            name="rules",
            status="FINDINGS"
            if counts or r.findings
            else "PASS"
            if rule_files
            else "SKIPPED",
            detail=f"{rule_files}/{len(s.files)} text files. See metadata.static_rule_files.",
            version=RULE_VERSION,
        )
    )
    if failures:
        r.checks.append(
            Check(
                name="manifest or source parsing", status="FAILED", detail=str(failures)
            )
        )
    if level != "quick":
        analyze_flows(s, trees, r, level == "deep")
    if level == "deep":
        from .lifecycle import inspect_lifecycle
        from .shell_flow import inspect_upload
        from .taint import Engine

        Engine(s, r, flow_seconds, flow_expressions).analyze()
        for name in s.files:
            if name.endswith((".sh", ".bash")):
                inspect_upload(name, s.files[name], r)
        inspect_lifecycle(s, r)
    return r
