"""Stable location identities and compact references for machine consumers."""

import hashlib
import json
from collections import defaultdict
from typing import Any

from .models import Check, Evidence, Finding, Report


def position(e: Evidence) -> tuple[str, int, int | None, str, str]:
    return e.file, e.line, e.column, e.digest, e.indicator


def legacy_key(f: Finding) -> tuple[str, str, str]:
    package = f.advisories[0] if f.advisories else None
    identity = f.id + (f" {package.package}@{package.version}" if package else "")
    if package and package.canonical_purl:
        identity = (
            str(f.effective_exposure.get("canonical_advisory", f.id))
            + " "
            + package.canonical_purl
        )
    if f.verification and f.supporting_evidence:
        identity += f" {f.classification_basis} {f.evidence.line}"
    if f.id.startswith("CodeQL/") and f.scanner_evidence:
        identity += " " + str(f.scanner_evidence[0].get("identity", ""))
    return identity, f.evidence.file, f.evidence.digest


def legacy_fingerprint(f: Finding) -> str:
    return hashlib.sha256(repr(legacy_key(f)).encode()).hexdigest()


def fingerprint(f: Finding) -> str:
    # Exclude run-specific hashes, timestamps, severity and advisory ordering.
    fields = (
        legacy_key(f),
        position(f.evidence),
        f.classification_basis,
        f.verification,
        [position(x) for x in f.supporting_evidence],
    )
    return hashlib.sha256(
        json.dumps(fields, separators=(",", ":")).encode()
    ).hexdigest()


def key(f: Finding) -> tuple[str, str, str]:
    identity, file, digest = legacy_key(f)
    return (
        f"{identity} {f.evidence.line}:{f.evidence.column or '?'}",
        file,
        digest + " " + fingerprint(f),
    )


def unique(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    levels = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    for f in findings:
        prior = seen.setdefault(fingerprint(f), f)
        if prior is f:
            continue
        if levels.index(f.severity) > levels.index(prior.severity):
            prior.severity = f.severity
        prior.scanner_evidence.extend(
            row for row in f.scanner_evidence if row not in prior.scanner_evidence
        )
    return list(seen.values())


def link_evidence(r: Report) -> None:
    paths: dict[tuple[tuple[str, int, int | None, str, str], ...], list[int]] = (
        defaultdict(list)
    )
    for i, flow in enumerate(r.flows):
        if flow.sink:
            paths[tuple(map(position, flow.path))].append(i)
    for f in r.findings + r.capabilities:
        if f.id in {"RA-FLOW", "RA-BOUNDARY"} or f.id.startswith("RA-WEB-"):
            f.flow_indices = paths.get(
                tuple(map(position, [*f.supporting_evidence, f.evidence])), []
            )
            if f.flow_indices and not f.verification:
                f.verification = r.flows[f.flow_indices[0]].verification
            method = "STATIC_DATA_FLOW"
            limit = "Static value path only. Runtime execution, consent and intent are unknown."
        elif f.advisories:
            method = "DEPENDENCY_ADVISORY"
            limit = "Package matching does not establish runtime reachability."
        elif f.id.startswith("CodeQL/"):
            method = "SARIF_IMPORT"
            limit = (
                "Producer-reported locations. Inspect scanner_evidence for path gaps."
            )
        elif f.id.startswith("semgrep/"):
            method = "SEMGREP_RULE"
            limit = "Static rule match. Check data origin, guards and configuration."
        elif f.id.startswith("gitleaks/"):
            method = "SECRET_SCANNING"
            limit = "No credential validation or use was attempted."
        elif f.supporting_evidence or f.weaknesses:
            method = "STRUCTURAL_ANALYSIS"
            limit = "Bounded structural analysis. Runtime behavior is unknown."
        else:
            method = "STATIC_RULE"
            limit = "Review the cited operation in context. Reachability is unknown."
        f.detection_method = method
        f.classification_basis = f.classification_basis or f.verification or method
        f.analysis_limit = f.analysis_limit or limit


def analysis_status(check: Check, receipt: dict[str, Any], freshness: object) -> str:
    """An execution receipt cannot by itself certify full analysis."""
    if check.outcome == "TIMEOUT":
        return "TIMEOUT"
    if check.failure_kind == "SCANNER_DIAGNOSTICS" or check.rejected_records:
        return "PARTIAL_ANALYSIS"
    if check.status == "FAILED":
        return "SCAN_FAILED"
    if check.outcome == "NOT_APPLICABLE" or receipt["status"] == "NOT_APPLICABLE":
        return "NOT_APPLICABLE"
    if receipt["status"] == "UNSUPPORTED":
        return "UNSUPPORTED"
    if check.outcome == "SKIPPED":
        return "SKIPPED"
    if check.name == "trivy" and freshness == "UPDATE_OVERDUE":
        return "DATABASE_STALE"
    if receipt["status"] != "ANALYZED" or (
        check.name == "trivy" and freshness == "UNKNOWN"
    ):
        return "PARTIAL_ANALYSIS"
    return "FINDINGS" if check.status == "FINDINGS" else "NO_FINDINGS"


def index_report(r: Report, gaps: list[dict[str, object]]) -> None:
    """Index existing evidence instead of copying raw observations to a second report."""
    questions: list[dict[str, Any]] = []
    execution = r.metadata.get("codeql_execution")
    if isinstance(execution, dict):
        if execution["source_projection"]["status"] == "UNKNOWN":
            gaps.append(
                {
                    "scanner": "CodeQL",
                    "outcome": "UNKNOWN",
                    "reason": "See metadata.codeql_execution.source_projection. Extraction does not confirm every file.",
                }
            )
    elif "codeql_sarif" in r.metadata:
        gaps.append(
            {
                "scanner": "CodeQL",
                "outcome": "UNKNOWN",
                "reason": "Imported SARIF does not attest to the input projection or per-file coverage.",
            }
        )
    refresh = r.metadata.get("trivy_refresh")
    refresh_failed = isinstance(refresh, dict) and refresh.get("status") == "FAILED"
    if refresh_failed:
        gaps.append(
            {
                "scanner": "trivy",
                "outcome": "DATABASE_REFRESH_FAILED",
                "reason": "The last explicit refresh failed. Check the recorded snapshot and retry separately.",
            }
        )
    coverage = r.metadata.get("scanner_coverage")
    if isinstance(coverage, dict):
        checks = {c.name: c for c in r.checks}
        freshness = r.dependency_assessment["database_freshness"]
        for scanner, receipt in sorted(coverage.items()):
            if scanner in checks:
                check = checks[scanner]
                receipt["raw_outcome"] = check.outcome
                receipt["analysis_status"] = analysis_status(check, receipt, freshness)
                if (
                    scanner == "trivy"
                    and refresh_failed
                    and receipt["analysis_status"] in {"FINDINGS", "NO_FINDINGS"}
                ):
                    receipt["analysis_status"] = "PARTIAL_ANALYSIS"
            if receipt["status"] in {"UNKNOWN", "PARTIAL"}:
                gaps.append(
                    {
                        "scanner": scanner,
                        "outcome": receipt["status"],
                        "reason": "See metadata.scanner_coverage for file dispositions.",
                    }
                )
    if r.metadata.get("rust_partial_files"):
        gaps.append(
            {
                "dimension": "rust_quality_files",
                "outcome": "PARTIAL_ANALYSIS",
                "reason": "Unmodeled Rust expressions. Inspect rust_quality_files for per-file barriers.",
            }
        )
    for name in (
        "inventory",
        "language_parser",
        "static_rules",
        "sensitive_data_flow",
        "dependency_audit",
    ):
        c = r.coverage[name]
        if c.status != "COMPLETE" and c.total != 0:
            gaps.append(
                {"dimension": name, "outcome": c.status, "reason": c.limitation}
            )
    if r.metadata.get("rule_truncations") or r.metadata.get(
        "boundary_finding_limit_reached"
    ):
        gaps.append(
            {
                "dimension": "static_rules",
                "outcome": "BUDGET_EXHAUSTED",
                "reason": "Match limit reached. See rule_truncations or boundary_finding_limit_reached.",
            }
        )
    for name in ("unresolved_calls", "unsupported_constructs", "budget_exhaustion"):
        if name in r.coverage and r.coverage[name].analyzed:
            questions.append(
                {
                    "dimension": name,
                    "count": r.coverage[name].analyzed,
                    "question": "Which unmodeled operations could change the static path?",
                }
            )
    for status in (
        "HEURISTIC_MATCH",
        "PARTIAL_PATH",
        "UNRESOLVED",
        "STATIC_PATH_VERIFIED",
    ):
        indices = [i for i, flow in enumerate(r.flows) if flow.verification == status]
        if indices:
            questions.append(
                {
                    "verification": status,
                    "flow_indices": indices,
                    "question": (
                        "Does the operation run with authorization and an approved destination?"
                        if status == "STATIC_PATH_VERIFIED"
                        else "Can the source be linked to a reachable sink?"
                    ),
                }
            )
    if (
        "trivy_database" in r.metadata
        and r.dependency_assessment["database_freshness"] == "UNKNOWN"
    ):
        gaps.append(
            {
                "scanner": "trivy",
                "outcome": "DATABASE_FRESHNESS_UNKNOWN",
                "reason": "Missing, inconsistent or unzoned database schedule.",
            }
        )
    if gaps:
        questions.append(
            {
                "dimension": "coverage_gaps",
                "question": "Which omitted inputs or unconfirmed scanner results require review?",
            }
        )
    if r.dependency_assessment["database_freshness"] == "UPDATE_OVERDUE":
        gaps.append(
            {
                "scanner": "trivy",
                "outcome": "DATABASE_UPDATE_OVERDUE",
                "reason": "The recorded NextUpdate precedes this audit.",
            }
        )
        questions.append(
            {
                "dimension": "database_freshness",
                "question": "Would a refreshed database change the dependency assessment?",
            }
        )
    r.metadata["coverage_gaps"] = gaps
    r.metadata["unresolved_security_questions"] = questions
    r.metadata["manual_review_candidates"] = [
        {
            "finding_index": i,
            "reason": f.secret_classification or f.verification or f.detection_method,
        }
        for i, f in enumerate(r.findings)
    ]
    r.metadata["database_freshness"] = {
        "trivy": {
            "status": r.dependency_assessment["database_freshness"],
            "refresh_status": refresh.get("status")
            if isinstance(refresh, dict)
            else None,
            "snapshot": "metadata.trivy_database"
            if r.metadata.get("trivy_database")
            else None,
        },
        "osv-scanner": {
            "status": "UNKNOWN",
            "snapshot": "metadata.osv_databases"
            if r.metadata.get("osv_databases")
            else None,
        },
    }
