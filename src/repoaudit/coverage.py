"""Coverage denominators describe the unit actually counted in this audit."""

import re
from collections import Counter
from pathlib import PurePosixPath

from .models import Coverage, Evidence, Finding, Report

CAPABILITIES = {
    "RA-CRED",
    "RA-ENV",
    "RA-NET",
    "RA-EXEC",
    "RA-BUILD",
    "RA-RUSTBUILD",
    "RA-UPDATE",
}
ORDER = [
    "HARDCODED_RUNTIME_ENDPOINT",
    "TELEMETRY_ENDPOINT",
    "UPDATE_ENDPOINT",
    "CONFIGURABLE_ENDPOINT",
    "DYNAMIC_ENDPOINT",
    "BUILD_TOOL_ENDPOINT",
    "PACKAGE_REGISTRY",
    "FUNDING_METADATA",
    "DEPENDENCY_METADATA",
    "UNKNOWN",
    "TEST_FIXTURE",
    "DOCUMENTATION_REFERENCE",
]


def endpoint_class(name: str, line: str, preceding: str = "") -> str:
    p = PurePosixPath(name.lower())
    if p.suffix in {".md", ".rst", ".adoc"} or "docs" in p.parts:
        return "DOCUMENTATION_REFERENCE"
    if any(
        x in {"test", "tests", "fixtures", "testdata"} for x in p.parts
    ) or re.search(r"(?:_test|_tests|\.test|\.spec)\.", p.name):
        return "TEST_FIXTURE"
    if p.name == "package-lock.json":
        if re.search(
            r'"resolved"\s*:\s*"https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com)/',
            line,
        ):
            return "PACKAGE_REGISTRY"
        if re.search(r'"funding"\s*:\s*(?:\{[^{}]*|\[[^\]]*)$', preceding):
            return "FUNDING_METADATA"
        return "DEPENDENCY_METADATA"
    if ".github" in p.parts and "workflows" in p.parts:
        return "BUILD_TOOL_ENDPOINT"
    if p.suffix in {".js", ".ts", ".tsx", ".jsx"} and re.search(
        r"(?:const|let)\s+\w*(?:provider|endpoint|baseurl)\w*\s*=\s*\{[^{}]{0,320}$",
        preceding,
        re.IGNORECASE,
    ):
        return "CONFIGURABLE_ENDPOINT"
    if p.suffix in {".toml", ".json", ".ini", ".yaml", ".yml"} and re.search(
        "endpoint|base_url|server_url", line, re.IGNORECASE
    ):
        return "CONFIGURABLE_ENDPOINT"
    if re.search(r"\b(fetch|post|get|sendBeacon|NewRequest)\s*\(", line):
        if re.search("telemetry|analytics", line, re.IGNORECASE):
            return "TELEMETRY_ENDPOINT"
        if re.search("update|release", line, re.IGNORECASE):
            return "UPDATE_ENDPOINT"
        return "HARDCODED_RUNTIME_ENDPOINT"
    return "UNKNOWN"


def rank(e: Evidence) -> int:
    return ORDER.index(e.indicator) if e.indicator in ORDER else len(ORDER)


def separate_capabilities(r: Report) -> None:
    def capability(f: Finding) -> bool:
        return f.severity == "INFO" and (
            f.id in CAPABILITIES
            or f.id == "RA-OBF"
            and f.classification_basis
            in {"AUDIO_DECODING", "SERIALIZATION", "CRYPTOGRAPHIC_TRANSFORMATION"}
        )

    r.capabilities.extend(f for f in r.findings if capability(f))
    r.findings = [f for f in r.findings if not capability(f)]


def rule_scope(
    path: PurePosixPath, source: str, extensions: set[str]
) -> tuple[str, str]:
    name = path.name.lower()
    if path.suffix.lower() in extensions:
        return "ANALYZED", "supported extension"
    if source.startswith("#!"):
        return "ANALYZED", "shebang"
    if name in {
        "dockerfile",
        "containerfile",
        "makefile",
        "go.mod",
        "go.sum",
        ".zshrc",
        ".bashrc",
        ".profile",
    } or name.startswith(("dockerfile.", "containerfile.")):
        return "ANALYZED", "build, shell or dependency input"
    if name.endswith(".in") and path.with_suffix("").suffix.lower() in extensions:
        return "ANALYZED", "source template"
    if path.suffix.lower() in {".md", ".rst"} or name in {"license", ".gitignore"}:
        return "NOT_APPLICABLE", "documentation or repository metadata"
    if path.suffix.lower() == ".txt" and all(
        not line.strip() or line.lstrip().startswith("#")
        for line in source.splitlines()
    ):
        return "NOT_APPLICABLE", "empty or comment-only text"
    return "UNSUPPORTED", "unrecognized file type"


def inventory_status(name: str, reason: str) -> str:
    if reason == "excluded":
        return "EXCLUDED"
    if reason in {"oversize", "text budget exceeded"}:
        return "BUDGET_EXHAUSTED"
    if reason.startswith("binary"):
        return (
            "NOT_APPLICABLE"
            if PurePosixPath(name).suffix.lower()
            in {".gif", ".png", ".jpg", ".jpeg", ".webp"}
            else "UNSUPPORTED"
        )
    if "error" in reason or "failed" in reason:
        return "FAILED"
    return "SKIPPED"


def normalize_flows(r: Report) -> None:
    linked = {
        (f.source.file, f.source.line, f.source.column) for f in r.flows if f.sink
    }
    r.flows = [
        f
        for f in r.flows
        if f.sink or (f.source.file, f.source.line, f.source.column) not in linked
    ]


def finalize(r: Report) -> None:
    if not r.capabilities:
        separate_capabilities(r)
    r.endpoints = [
        {"host": host, "classification": min(citations, key=rank).indicator}
        for host, citations in r.domain_evidence.items()
        if citations
    ]
    if any(f.sink and f.destination == "Unknown" for f in r.flows):
        r.endpoints.append({"host": "Unknown", "classification": "DYNAMIC_ENDPOINT"})
    r.endpoints.sort(
        key=lambda v: (
            ORDER.index(v["classification"]) if v["classification"] in ORDER else 9,
            v["host"],
        )
    )
    normalize_flows(r)
    inv = r.inventory
    checks = {c.name: c.status for c in r.checks}

    def count(
        name: str,
        unit: str,
        total: int,
        analyzed: int,
        limitation: str,
        failed: int = 0,
    ) -> None:
        r.coverage[name] = Coverage(
            status="COMPLETE"
            if analyzed == total and total
            else "PARTIAL"
            if analyzed
            else "NOT_ANALYZED",
            unit=unit,
            total=total,
            analyzed=analyzed,
            failed=failed,
            skipped=max(0, total - analyzed - failed),
            limitation=limitation,
        )

    gap = r.metadata.get("inventory_gap")
    count("acquisition", "snapshots", 1, int(not gap), "Only the selected snapshot.")
    if gap:
        r.coverage["acquisition"].status = "PARTIAL"
        r.coverage[
            "acquisition"
        ].limitation = "Inventory stopped at the configured resource boundary."

    count(
        "inventory",
        "inventory entries",
        inv["text_files"] + inv["skipped"],
        inv["text_files"],
        "Skipped entries may represent entire directories.",
    )
    unvisited = 0
    if isinstance(gap, dict):
        inventory = r.coverage["inventory"]
        remaining = gap.get("remaining_entries")
        inventory.status = "PARTIAL"
        if isinstance(remaining, int):
            inventory.total = inv["text_files"] + inv["skipped"] + remaining
            unvisited = remaining
        else:
            inventory.total = None
    count(
        "static_rules",
        "text files",
        inv["text_files"],
        inv["rule_files"],
        "Bounded locations per rule, file and scan. See metadata.rule_match_limits and rule_truncations.",
    )
    omitted = {
        file: {"status": inventory_status(file, reason), "reason": reason}
        for file, reason in r.skipped_files.items()
    }
    r.metadata["inventory_omissions"] = omitted
    for dimension, rows in (
        ("inventory", omitted),
        ("static_rules", r.metadata.get("static_rule_files")),
    ):
        if not isinstance(rows, dict):
            continue
        counts = Counter(row["status"] for row in rows.values())
        dimension_coverage = r.coverage[dimension]
        dimension_coverage.not_applicable = counts["NOT_APPLICABLE"]
        dimension_coverage.unsupported = counts["UNSUPPORTED"]
        dimension_coverage.excluded = counts["EXCLUDED"]
        dimension_coverage.budget_exhausted = counts["BUDGET_EXHAUSTED"] + (
            unvisited if dimension == "inventory" else 0
        )
        dimension_coverage.failed = counts["FAILED"]
        dimension_coverage.skipped = counts["SKIPPED"]
        dimension_coverage.raw_coverage = dimension_coverage.percentage
        if dimension_coverage.total is not None:
            dimension_coverage.eligible = (
                dimension_coverage.total - dimension_coverage.not_applicable
            )
            dimension_coverage.applicable_coverage = (
                round(
                    100 * dimension_coverage.analyzed / dimension_coverage.eligible, 1
                )
                if dimension_coverage.eligible
                else None
            )
    count(
        "language_parser",
        "eligible source files",
        inv.get("ir_eligible", inv.get("python_eligible", 0)),
        inv.get("ir_parsed", inv.get("python_ast_files", 0)),
        "Only supported grammar families at this level.",
        inv.get("ir_failed", 0),
    )
    count(
        "sensitive_data_flow",
        "indexed IR functions",
        inv.get("ir_functions", 0),
        inv.get("ir_analyzed", 0),
        "Entry bodies visited. Barriers and budgets truncate paths. Python flow is separate.",
    )
    counters = r.metadata.get("security_resolution")
    if isinstance(counters, dict):
        for metric, field, unit in [
            (
                "call_target_resolution",
                "resolved_internal_call_sites",
                "resolved internal call sites",
            ),
            (
                "source_to_sink_resolution",
                "observed_source_sink_pairs",
                "observed IR source/sink pairs",
            ),
            (
                "unresolved_calls",
                "unresolved_tainted_or_ambiguous_call_sites",
                "unresolved security-relevant call sites",
            ),
            (
                "unsupported_constructs",
                "unsupported_construct_observations",
                "unsupported construct observations",
            ),
            ("budget_exhaustion", "budget_events", "analysis budget events"),
        ]:
            if isinstance(counters.get(field), int):
                r.coverage[metric] = Coverage(
                    status="OBSERVED",
                    unit=unit,
                    analyzed=counters[field],
                    limitation="Observed count. Total population and runtime reachability are unknown.",
                )
    dep = sum(checks.get(n) in {"PASS", "FINDINGS"} for n in ("trivy", "osv-scanner"))
    count(
        "dependency_audit",
        "dependency adapters",
        2,
        dep,
        "Tool completion does not establish coverage of every dependency.",
    )
    llm = [
        v
        for v in r.semantic_reviews
        if "assessment" in v and v["assessment"] != "Unverified Hypothesis"
    ]
    candidate_total = len(r.findings) + sum(f.id == "RA-OBF" for f in r.capabilities)
    count(
        "semantic_review",
        "candidate findings",
        candidate_total,
        min(len(llm), candidate_total),
        "Annotations with checked citations, including insufficient evidence. See semantic analysis_status and classified_annotations for classification coverage.",
    )
    workflows = r.metadata.get("workflows", [])
    scope = r.metadata.get("static_rule_files")
    count(
        "build_pipeline",
        "workflow files",
        len(workflows) if isinstance(workflows, list) else 0,
        sum(scope.get(file, {}).get("status") == "ANALYZED" for file in workflows)
        if isinstance(workflows, list) and isinstance(scope, dict)
        else 0,
        "Only workflow files that completed the static rules pass.",
    )
    for name in ("release_integrity", "runtime_analysis"):
        r.coverage[name] = Coverage(
            status="NOT_ANALYZED",
            unit="artifacts" if name == "release_integrity" else "executions",
            limitation="Not performed in a source scan.",
        )
