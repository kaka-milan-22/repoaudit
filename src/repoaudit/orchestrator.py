import hashlib
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path

from .acquisition import DiskText, Snapshot, acquire
from .advisories import correlate, exposure
from .analysis import RULE_BYTES, RULE_VERSION, RULES, analyze
from .codeql_merge import merge_codeql
from .codeql_runner import run_codeql
from .codeql_sarif import import_codeql
from .config import Config
from .coverage import finalize, normalize_flows, separate_capabilities
from .evidence_index import index_report, link_evidence, unique
from .models import Check, Level, Report
from .providers import review
from .scanners import scanners
from .storage import rule_cache


async def audit(
    target: str,
    ref: str | None,
    level: Level,
    offline: bool,
    no_ai: bool,
    c: Config,
    preview_ai: bool = False,
    progress: Callable[[str], None] | None = None,
    codeql_sarif: Path | None = None,
    codeql: bool = False,
    independent: bool = False,
) -> Report:
    if codeql and codeql_sarif is not None:
        raise ValueError("--codeql and --codeql-sarif cannot be used together.")
    s = acquire(target, ref, offline or preview_ai, progress, c.text_budget_mib << 20)
    try:
        return await audit_snapshot(
            s,
            level,
            offline,
            no_ai,
            c,
            preview_ai,
            progress,
            codeql_sarif,
            codeql,
            independent,
        )
    finally:
        if isinstance(s.files, DiskText):
            s.files.stream.close()


async def audit_snapshot(
    s: Snapshot,
    level: Level,
    offline: bool,
    no_ai: bool,
    c: Config,
    preview_ai: bool,
    progress: Callable[[str], None] | None,
    codeql_sarif: Path | None,
    codeql: bool,
    independent: bool = False,
) -> Report:
    settings = {
        "level": level,
        "offline": offline,
        "no_ai": no_ai,
        "preview_ai": preview_ai,
        "independent": independent,
        "engine": version("repoaudit"),
        **c.model_dump(),
    }
    if progress:
        progress("Parsing source and tracing data flow")
    with rule_cache(s, settings) as cache:
        r = analyze(
            s,
            level,
            cache,
            flow_seconds=c.flow_seconds,
            flow_expressions=c.flow_expressions,
        )
    r.configuration.update(settings)
    if progress:
        progress("[4/5] Running security scanners")
    await scanners(s, r, c, level != "quick")
    if "semgrep_policy" in r.metadata:
        from importlib.resources import files

        from .context_filter import apply_context

        r.metadata["context_filter_sha256"] = hashlib.sha256(
            files("repoaudit").joinpath("context_filter.py").read_bytes()
        ).hexdigest()
        apply_context(s.files, r)
    if codeql_sarif is not None:
        import_codeql(codeql_sarif, s, r)
    elif codeql:
        run_codeql(s, r, c.timeout)
    if progress:
        progress("Correlating scanner evidence")
    r.findings = correlate(
        sorted(r.findings, key=lambda f: (f.id, f.evidence.file, f.evidence.line))
    )
    exposure(s.files, r.findings)
    if "codeql_sarif" in r.metadata:
        merge_codeql(s, r)
    separate_capabilities(r)
    r.findings = unique(r.findings)
    r.capabilities = unique(r.capabilities)
    r.findings.sort(
        key=lambda f: (f.evidence.file, f.evidence.line, f.evidence.column or 0, f.id)
    )
    r.metadata["report_schema"] = "0.3.0"
    policies: dict[str, object] = {
        "RepoAudit": {
            "version": RULE_VERSION,
            "yaml_sha256": hashlib.sha256(RULE_BYTES).hexdigest(),
            "yaml_rules": len(RULES),
        },
    }
    if level == "deep":
        from .quality import provenance

        policies["structured_analysis"] = provenance()
    if "semgrep_policy" in r.metadata:
        policies["semgrep"] = r.metadata.pop("semgrep_policy")
    r.metadata["rule_set_provenance"] = policies
    normalize_flows(r)
    link_evidence(r)
    if progress:
        progress("Validating evidence and preparing report")
    enabled = level != "quick" and not no_ai and not offline
    # Isolate model-facing code. Only annotations and review accounting return.
    view = r.model_copy(deep=True) if enabled or preview_ai else r
    await review(s, view, c, enabled, preview_ai, independent)
    if view is not r:
        r.semantic_reviews = view.semantic_reviews
        r.checks.extend(check for check in view.checks if check.name == "semantic")
        for field in (
            "semantic_admission",
            "independent_audit",
            "ai_preview",
            "ai_preview_expansions",
            "llm_usage",
        ):
            if field in view.metadata:
                r.metadata[field] = view.metadata[field]
    r.checks.sort(key=lambda c: c.name)
    r.limitations = [
        "Indicators and literal domain references require context. Static flows do not establish runtime transfer, intent or consent.",
        "Rule matches are bounded. Inspect rule_truncations and scanner_coverage. Scanner completion alone cannot establish file coverage.",
        "Release binaries, source correspondence, provenance and signatures are unverified. Repository metadata outside the collected fields is Unknown.",
    ]
    if s.repository.startswith("https://"):
        r.limitations.append(
            "Acquisition covers the GitHub source archive; export-ignore, submodules and release assets can omit upstream content."
        )
    if s.skipped or s.metadata.get("inventory_gap"):
        r.limitations.append("Skipped inventory entries were not analyzed.")
    if level != "quick" and not any(
        c.name in {"trivy", "osv-scanner"} and c.status in {"PASS", "FINDINGS"}
        for c in r.checks
    ):
        r.checks.append(
            Check(
                name="dependency vulnerability database",
                status="SKIPPED",
                detail="No usable vulnerability database result; dependency coverage incomplete",
            )
        )
    gaps = bool(
        s.skipped
        or s.metadata.get("inventory_gap")
        or r.metadata.get("boundary_finding_limit_reached")
    ) or any(
        c.status not in {"PASS", "FINDINGS"}
        for c in r.checks
        if c.name != "semantic" and level != "quick"
    )
    if any(f.severity in {"CRITICAL", "HIGH"} for f in r.findings):
        r.status = "HIGH_RISK"
    elif any(f.severity == "MEDIUM" for f in r.findings):
        r.status = "REVIEW_REQUIRED"
    elif (
        gaps
        or not r.inventory["rule_files"]
        or any(c.incomplete_execution for c in r.checks if c.name != "semantic")
    ):
        r.status = "INCOMPLETE"
    else:
        r.status = "NO_SIGNIFICANT_FINDINGS"
    gaps_detail: list[dict[str, object]] = [
        {
            "finding_class": "Coverage Gap",
            "scanner": check.name,
            "outcome": check.outcome,
            "reason": check.failure_reason or check.execution_status or check.detail,
        }
        for check in r.checks
        if check.name != "semantic"
        and check.outcome in {"FAILED", "SKIPPED", "TIMEOUT"}
    ]
    if s.skipped or s.metadata.get("inventory_gap"):
        gaps_detail.append(
            {
                "finding_class": "Coverage Gap",
                "source": "acquisition",
                "files": len(s.skipped),
            }
        )
    finalize(r)
    index_report(r, gaps_detail)
    return r
