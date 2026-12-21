"""Source-only decision policy. An advisory cannot establish intent or authorization."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .integrity import Verification
    from .models import Report


def database_overdue(deadline: object, timestamp: datetime) -> bool:
    overdue = False
    if isinstance(deadline, str):
        try:
            due = datetime.fromisoformat(deadline)
            overdue = (
                due.tzinfo is not None
                and timestamp.tzinfo is not None
                and due < timestamp
            )
        except ValueError:
            pass
    return overdue


def database_window(updated: object, deadline: object, timestamp: datetime) -> str:
    """Describe the publisher schedule only. No online freshness inference."""
    if database_overdue(deadline, timestamp):
        return "UPDATE_OVERDUE"
    if isinstance(updated, str) and isinstance(deadline, str):
        try:
            start, due = (
                datetime.fromisoformat(updated),
                datetime.fromisoformat(deadline),
            )
            if start <= timestamp < due:
                return "WITHIN_UPDATE_WINDOW"
            if start <= timestamp == due:
                return "UPDATE_OVERDUE"
        except (TypeError, ValueError):
            pass
    return "UNKNOWN"


def dependency_assessment(r: Report) -> dict[str, object]:
    checks = {c.name: c.status for c in r.checks if c.name in {"osv-scanner", "trivy"}}
    completed = sum(v in {"PASS", "FINDINGS"} for v in checks.values())
    groups = [
        f for f in r.findings if f.advisories or f.category == "Known Vulnerability"
    ]
    known = [
        a.native_severity
        for f in groups
        for a in f.advisories
        if a.native_severity.upper()
        in {"LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"}
    ]
    db = r.metadata.get("trivy_database")
    deadline = db.get("next_update") if isinstance(db, dict) else None
    window = database_window(
        db.get("updated_at") if isinstance(db, dict) else None, deadline, r.timestamp
    )
    overdue = window == "UPDATE_OVERDUE"
    status = (
        ("ADVISORIES_REPORTED" if known else "ADVISORY_SEVERITY_UNKNOWN")
        if groups
        else (
            "SCANNER_FAILED"
            if "FAILED" in checks.values()
            else "DATABASE_UPDATE_OVERDUE"
            if overdue
            else "NO_KNOWN_ADVISORIES"
            if completed == 2
            else "PARTIAL_SCANNER_COVERAGE"
            if completed
            else "NOT_ANALYZED"
        )
    )
    return {
        "status": status,
        "scanners_completed": completed,
        "scanners_expected": 2,
        "scanner_status": checks,
        "advisory_count": len(groups),
        "coverage": "PARTIAL" if completed else "UNKNOWN",
        "database_freshness": window,
        "limitation": "Applies to observed dependency inputs and the recorded database snapshots. Inventory completeness and database freshness are not independently verified.",
    }


def assess(r: Report, artifact: Verification | None = None) -> dict[str, str]:
    ranks = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    complete = r.coverage
    parsed = complete.get("language_parser")
    inspected = bool(r.inventory.get("rule_files"))
    resolution = r.metadata.get("security_resolution")
    resolution_gaps = not isinstance(resolution, dict) or any(
        resolution.get(k, 0)
        for k in (
            "unsupported_construct_observations",
            "budget_events",
            "unresolved_tainted_or_ambiguous_call_sites",
        )
    )
    lifecycle = r.metadata.get("npm_lifecycle")
    if (
        r.metadata.get("npm_lifecycle_truncated")
        or isinstance(lifecycle, list)
        and any(
            isinstance(row, dict) and row.get("status") in {"FILE_ABSENT", "UNRESOLVED"}
            for row in lifecycle
        )
    ):
        resolution_gaps = True
    failed = any(c.incomplete_execution for c in r.checks if c.name != "semantic")
    scanner_scope = r.metadata.get("scanner_coverage")
    if isinstance(scanner_scope, dict) and any(
        row.get("status") not in {"ANALYZED", "NOT_APPLICABLE"}
        for row in scanner_scope.values()
    ):
        resolution_gaps = True
    if r.metadata.get("boundary_finding_limit_reached") or r.metadata.get(
        "rust_partial_files"
    ):
        resolution_gaps = True
    if "codeql_sarif" in r.metadata:
        # Native extraction and external SARIF both lack a complete per-file receipt.
        resolution_gaps = True
    if not inspected:
        coverage = "FAILED" if failed else "INCOMPLETE"
    elif (
        failed
        or not parsed
        or not parsed.analyzed
        or (
            "trivy_database" in r.metadata
            and r.dependency_assessment["database_freshness"] != "WITHIN_UPDATE_WINDOW"
        )
    ):
        coverage = "INCOMPLETE"
    elif (
        not resolution_gaps
        and all(
            complete.get(k) and complete[k].status == "COMPLETE"
            for k in (
                "acquisition",
                "inventory",
                "language_parser",
                "static_rules",
                "dependency_audit",
                "sensitive_data_flow",
            )
        )
        and not any(
            x.sink is None or x.verification != "STATIC_PATH_VERIFIED" for x in r.flows
        )
    ):
        coverage = "COMPLETE_WITHIN_SCOPE"
    else:
        coverage = "PARTIAL"

    malicious = (
        "INSUFFICIENT_COVERAGE"
        if not inspected
        or not parsed
        or not parsed.analyzed
        or any(c.status == "FAILED" and c.name == "rules" for c in r.checks)
        else "NO_CONFIRMED_BEHAVIOR"
    )
    for f in r.findings:
        if f.finding_class == "Sensitive Data Flow":
            continue
        if (
            f.category
            in {"Credential Theft", "Backdoor", "Persistence", "Data Exfiltration"}
            and f.verified
            and f.confidence == "CONFIRMED"
        ):
            # Static paths alone never establish intent.
            malicious = "SUSPICIOUS"
            if any(
                path.verification == "STATIC_PATH_VERIFIED"
                and path.authorization == "UNAUTHORIZED"
                and path.sink == f.evidence
                for path in r.flows
            ):
                malicious = "CONFIRMED"
                break
        elif (
            f.category in {"Data Exfiltration", "Backdoor", "Persistence"}
            and f.verified
            and f.severity in {"HIGH", "CRITICAL"}
        ):
            malicious = "SUSPICIOUS"
    vulnerability = max(
        (
            f.severity
            for f in r.findings
            if (
                f.category
                in {"Known Vulnerability", "Access Control", "Privacy", "Cryptography"}
                or f.scanner in {"CodeQL", "semgrep"}
                or f.id.startswith(("RA-WEB-", "RA-STRUCT-"))
            )
            and f.severity != "INFO"
        ),
        key=ranks.index,
        default=None,
    )
    risk = vulnerability or (
        "NO_SIGNIFICANT_FINDINGS"
        if coverage == "COMPLETE_WITHIN_SCOPE"
        and not r.dependency_assessment["advisory_count"]
        else "UNKNOWN"
    )
    integrity = "UNVERIFIED"
    if artifact is not None:
        states = (artifact.checksum, artifact.signature, artifact.provenance)
        if "VERIFICATION_FAILED" in states:
            integrity = "VERIFICATION_FAILED"
        elif (
            artifact.signature == "SIGNATURE_VERIFIED"
            and artifact.provenance == "PROVENANCE_VERIFIED"
        ):
            # Verified provenance lacks source equivalence and a complete pipeline review.
            integrity = "PARTIALLY_VERIFIED"
    action = "MANUAL_REVIEW_REQUIRED"
    if malicious == "CONFIRMED" or integrity == "VERIFICATION_FAILED":
        action = "DO_NOT_EXECUTE"
    elif risk in {"CRITICAL", "HIGH"} or malicious == "SUSPICIOUS":
        action = "ISOLATED_EVALUATION_ONLY"
    elif any(f.verified and f.severity == "MEDIUM" for f in r.findings):
        action = "REMEDIATION_REQUIRED"
    elif (
        coverage == "COMPLETE_WITHIN_SCOPE"
        and risk == "NO_SIGNIFICANT_FINDINGS"
        and integrity == "PARTIALLY_VERIFIED"
    ):
        action = "NO_BLOCKING_FINDINGS_WITHIN_SCOPE"
    return {
        "malicious_behavior": malicious,
        "vulnerability_risk": risk,
        "supply_chain_integrity": integrity,
        "audit_completeness": coverage,
        "recommended_action": action,
    }
