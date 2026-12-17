from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path

from .acquisition import DiskText, Snapshot, acquire
from .advisories import correlate, exposure
from .analysis import analyze
from .codeql_merge import merge_codeql
from .codeql_runner import run_codeql
from .codeql_sarif import import_codeql
from .config import Config
from .coverage import finalize, separate_capabilities
from .models import Check, Level, Report
from .providers import review
from .reporting import key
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
    r.findings = correlate(
        sorted(r.findings, key=lambda f: (f.id, f.evidence.file, f.evidence.line))
    )
    exposure(s.files, r.findings)
    separate_capabilities(r)
    if progress:
        progress("Validating evidence and preparing report")
    await review(
        s, r, c, level != "quick" and not no_ai and not offline, preview_ai, independent
    )
    r.findings = list({key(f): f for f in r.findings}.values())
    if codeql_sarif is not None:
        import_codeql(codeql_sarif, s, r)
    elif codeql:
        run_codeql(s, r, c.timeout)
    if "codeql_sarif" in r.metadata:
        merge_codeql(s, r)
    r.findings.sort(key=lambda f: (f.evidence.file, f.evidence.line, f.id))
    r.checks.sort(key=lambda c: c.name)
    r.limitations = [
        "Indicators and literal domain references require context. Static flows do not establish runtime transfer, intent or consent.",
        "Rule inventory records the first match per rule per file. Python AST and bounded multi-language IR model selected expressions; consult per-dimension coverage.",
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
    gaps = bool(s.skipped or s.metadata.get("inventory_gap")) or any(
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
    r.metadata["coverage_gaps"] = gaps_detail
    finalize(r)
    return r
