from collections.abc import Callable

from .acquisition import acquire
from .advisories import correlate
from .analysis import analyze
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
) -> Report:
    if progress:
        progress("Acquiring source snapshot")
    s = acquire(target, ref, offline)
    settings = {
        "level": level,
        "offline": offline,
        "no_ai": no_ai,
        "preview_ai": preview_ai,
        "engine": "0.2.0",
        **c.model_dump(),
    }
    if progress:
        progress("Parsing source and tracing data flow")
    with rule_cache(s, settings) as cache:
        r = analyze(s, level, cache)
    r.configuration.update(settings)
    if progress:
        progress("Running configured isolated scanners")
    await scanners(s, r, c, level != "quick")
    r.findings = correlate(
        sorted(r.findings, key=lambda f: (f.id, f.evidence.file, f.evidence.line))
    )
    separate_capabilities(r)
    if progress:
        progress("Validating evidence and preparing report")
    await review(s, r, c, level != "quick" and not no_ai and not offline, preview_ai)
    r.findings = list({key(f): f for f in r.findings}.values())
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
    if s.skipped:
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
    gaps = bool(s.skipped) or any(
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
        or any(c.status == "FAILED" for c in r.checks)
    ):
        r.status = "INCOMPLETE"
    else:
        r.status = "NO_SIGNIFICANT_FINDINGS"
    finalize(r)
    if (
        any(v.get("conflict") == "REVIEW_REQUIRED" for v in r.semantic_reviews)
        and r.status != "HIGH_RISK"
    ):
        r.status = "REVIEW_REQUIRED"
    return r
