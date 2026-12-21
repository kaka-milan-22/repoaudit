import html
import json
from collections import Counter
from collections.abc import Sequence
from importlib.metadata import version
from typing import Any
from urllib.parse import quote

from rich.console import Console
from rich.text import Text

from .evidence_index import key, legacy_fingerprint
from .models import Check, Report
from .report_privacy import sanitized


def diff(old: Report, new: Report) -> dict[str, object]:
    if old.repository != new.repository:
        raise ValueError("reports must identify the same repository")

    def delta(a: set[str], b: set[str]) -> dict[str, list[str]]:
        return {"added": sorted(b - a), "removed": sorted(a - b)}

    def ids(r: Report) -> set[str]:
        return {" ".join(key(f)) for f in r.findings}

    return {
        "from": old.commit_sha,
        "to": new.commit_sha,
        "configuration_changed": old.configuration != new.configuration,
        "findings": delta(ids(old), ids(new)),
        "external_domains": delta(set(old.domains), set(new.domains)),
        **{
            k: delta(set(old.changes.get(k, [])), set(new.changes.get(k, [])))
            for k in old.changes.keys() | new.changes.keys()
        },
    }


def stats(r: Report) -> dict[str, int]:
    return dict(Counter(f.severity for f in r.findings))


def check_detail(c: Check) -> str:
    parts = [c.detail]
    if c.execution_status:
        parts.append("Execution " + c.execution_status)
    for row in c.individual_checks:
        parts.append(
            f"{row.get('name')} {row.get('status')} (score {row.get('score')}, {row.get('reason') or 'reason unavailable'})"
        )
    if c.failure_kind:
        parts.append(c.failure_kind)
    if c.failure_reason:
        parts.extend([c.failure_reason, c.sanitized_stderr, c.suggested_remediation])
    return " · ".join(p for p in parts if p)


EXPOSURE_NOTE = "A critical dependency advisory does not establish that the deployed application is directly exploitable."
AI_NOTE = "Experimental AI Review. Citation validation checks source references. Semantic correctness requires human review. Model confidence is self-reported."


def endpoint_groups(r: Report) -> dict[str, list[dict[str, str]]]:
    groups: dict[str, list[dict[str, str]]] = {}
    for host, refs in r.domain_evidence.items():
        for ref in refs:
            kind = ref.indicator
            group = (
                "dependency_metadata"
                if kind
                in {"PACKAGE_REGISTRY", "FUNDING_METADATA", "DEPENDENCY_METADATA"}
                else "documentation"
                if kind == "DOCUMENTATION_REFERENCE"
                else "runtime"
                if kind
                in {
                    "HARDCODED_RUNTIME_ENDPOINT",
                    "UPDATE_ENDPOINT",
                    "TELEMETRY_ENDPOINT",
                }
                else kind.lower()
            )
            groups.setdefault(group, []).append(
                {"host": host, "kind": kind, "location": f"{ref.file}:{ref.line}"}
            )
    return groups


def breakdown(r: Report) -> dict[str, object]:
    advisories = [f for f in r.findings if f.advisories]
    ranks = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    official = max(
        (
            str(f.effective_exposure.get("official_severity", "UNKNOWN"))
            for f in advisories
        ),
        key=lambda x: ranks.index(x) if x in ranks else -1,
        default="UNKNOWN",
    )
    scopes: set[str] = set()
    for f in advisories:
        if f.effective_exposure.get("official_severity") == official:
            labels = f.effective_exposure.get("dependency_scope")
            if isinstance(labels, list):
                scopes.update(str(label) for label in labels)
            else:
                scopes.add("UNKNOWN")
    return {
        "official_advisory_risk": official,
        "observed_scope_at_highest_severity": sorted(scopes),
        "application_runtime_exposure": "UNDETERMINED",
        "build_pipeline_exposure": "UNDETERMINED",
        "development_environment_exposure": "UNDETERMINED",
        "test_environment_exposure": "UNDETERMINED",
        "artifact_inclusion": "NOT_VERIFIED",
    }


def semantic_section(r: Report) -> dict[str, object]:
    return {
        "notice": AI_NOTE,
        "check": next((c.status for c in r.checks if c.name == "semantic"), "UNKNOWN"),
        "usage": r.metadata.get("llm_usage"),
        "annotations": r.semantic_reviews,
        "independent": r.metadata.get("independent_audit"),
        "preview": r.metadata.get("ai_preview"),
    }


def review_text(r: Report) -> str:
    section = semantic_section(r)
    lines = [AI_NOTE, "Check: " + str(section["check"])]
    usage = section["usage"]
    if isinstance(usage, dict):
        lines.extend(
            [
                "AI Finding Review",
                f"Candidates {usage.get('candidate_count')} · Reviewed {usage.get('validated_annotations')} · Classified {usage.get('classified_annotations')} · Insufficient Evidence {usage.get('insufficient_evidence')}",
            ]
        )
        audit = section["independent"]
        if isinstance(audit, dict):
            lines.append("Independent AI Audit")
            for key, value in audit.items():
                if isinstance(value, int):
                    lines.append(key.replace("_", " ").title() + " " + str(value))
            for name, status in audit.get("property_status", {}).items():
                if status == ["NOT_ANALYZED"]:
                    lines.append(name + " · NOT_ANALYZED")
            for row in audit["results"]:
                lines.append(
                    f"{terminal_text(row['file'])}:{row['line']} · {row['security_property']} · {row['classification']} · {row['validation_status']}"
                )
                for key in (
                    "evidence",
                    "explanation",
                    "model_reported_confidence",
                    "limitations",
                    "recommendation",
                ):
                    lines.append(
                        key.replace("_", " ").title() + " " + row.get(key, "Unknown")
                    )
        else:
            lines.append("Independent AI Audit · NOT_REQUESTED")
        if section["preview"]:
            lines.append("Local AI Preview\n" + display_section(section["preview"]))
        tokens = usage.get("token_breakdown") or {}
        lines.extend(
            [
                "AI Usage",
                f"Actual Model {', '.join(usage.get('models_returned', [])) or 'Unknown'}",
                f"Input Tokens {tokens.get('input', 'Unknown')} · Output Tokens {tokens.get('output', 'Unknown')} · Total Tokens {usage.get('provider_reported_tokens') if usage.get('provider_reported_tokens') is not None else 'Unknown'}",
                f"Budget Remaining {usage.get('remaining_admission_budget')} admission tokens",
                f"AI Execution {usage.get('execution_status')} · AI Analysis {usage.get('analysis_status')} · Overall Audit Status {r.scan_outcome}",
            ]
        )
        for field in (
            "cost_budget_remaining_usd",
            "rejected_responses",
            "context_expansions",
            "provider",
            "requested_model",
            "models_returned",
            "api_type",
            "successful_requests",
            "usage_reported_requests",
            "usage_complete",
            "cache_hits",
            "duration_seconds",
            "request_latency_seconds",
            "tokens_reserved",
            "remaining_admission_budget",
            "estimated_cost_ceiling_usd",
            "pricing_source",
            "pricing_updated_at",
            "cost_per_request_usd",
            "cost_per_validated_annotation_usd",
            "cost_per_classification_usd",
            "execution_status",
            "evidence_validation_status",
            "analysis_status",
            "rates",
            "diagnostics",
            "retry_count",
            "token_breakdown",
            "classified_annotations",
            "eligible_candidates",
            "candidate_count",
            "requests_sent",
            "validated_annotations",
            "rejected_annotations",
            "insufficient_evidence",
            "provider_failures",
            "provider_reported_tokens",
            "estimated_cost_usd",
        ):
            value = usage.get(field)
            lines.append(
                field.replace("_", " ").capitalize()
                + ": "
                + ("Unknown" if value is None else str(value))
            )
    fields = (
        "model",
        "provider_reported_model",
        "classification",
        "model_reported_confidence",
        "explanation",
        "attack_preconditions",
        "limitations",
        "evidence",
        "citation_file",
        "citation_line",
        "validation_status",
        "agreement",
    )
    for a in r.semantic_reviews:
        if "preview" in a:
            continue
        lines.extend(
            [
                "",
                f"{a.get('finding_id', 'Unknown')} · {a.get('file', 'Unknown')}:{a.get('line', 'Unknown')}",
            ]
        )
        for field in fields:
            lines.append(
                field.replace("_", " ").capitalize()
                + ": "
                + terminal_text(a.get(field, "Not supplied"))
            )
    return "\n".join(lines)


def display_section(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, indent=2)


def codeql_path_text(flows: list[dict[str, Any]]) -> str:
    paths = []
    for i, flow in enumerate(flows, 1):
        for j, thread in enumerate(flow["threadFlows"], 1):
            steps = []
            for step in thread["locations"]:
                point = step.get("evidence")
                if point is None:
                    steps.append("unmapped step")
                    continue
                where = f"{point['file']}:{point['line']}"
                if point["start_column"] is not None:
                    where += f":{point['start_column']}"
                steps.append(f"{step['role']} {where}")
            paths.append(f"Path {i}.{j}: " + " → ".join(steps))
    return " | ".join(paths) or "Incomplete evidence: no codeFlow"


def coverage_text(r: Report) -> str:
    lines = []
    for name, metric in r.coverage.items():
        if name not in {
            "inventory",
            "static_rules",
            "language_parser",
            "sensitive_data_flow",
        }:
            continue
        lines.append(
            f"{name} {metric.analyzed}/{metric.total} {metric.unit} · {metric.status} · {metric.limitation}"
        )
        if metric.raw_coverage is not None:
            lines.append(
                f"Eligible {metric.eligible} · Not Applicable {metric.not_applicable} · Unsupported {metric.unsupported} · Excluded {metric.excluded} · Skipped {metric.skipped} · Failed {metric.failed} · Budget Exhausted {metric.budget_exhausted}"
            )
            lines.append(
                f"Raw Coverage {metric.raw_coverage}% · Applicable Coverage "
                + (
                    f"{metric.applicable_coverage}%"
                    if metric.applicable_coverage is not None
                    else "Unknown"
                )
            )
    for section in ("inventory_omissions", "static_rule_files"):
        rows = r.metadata.get(section)
        if isinstance(rows, dict):
            reasons = Counter(
                row["reason"] for row in rows.values() if row["status"] != "ANALYZED"
            )
            if reasons:
                lines.append(
                    section
                    + " · "
                    + ", ".join(f"{reason} ({n})" for reason, n in reasons.items())
                )
    return "\n".join(lines)


def render(r: Report, fmt: str) -> str:
    r = sanitized(r)
    obj = r.model_dump(mode="json")
    obj["risk_summary"] = stats(r)
    obj["endpoint_groups"] = endpoint_groups(r)
    obj["exposure_breakdown"] = breakdown(r)
    obj["ai_semantic_review"] = semantic_section(r)
    exposure_note = EXPOSURE_NOTE
    exposure_text = display_section(obj["exposure_breakdown"])
    ai_text = review_text(r)
    data = json.dumps(obj, ensure_ascii=True, indent=2)
    if fmt == "json":
        return data
    decision = "\n".join(
        f"{k.replace(chr(95), chr(32)).title()}    {v}" for k, v in r.assessment.items()
    )
    decision += "\nDependency advisory check    " + str(
        r.dependency_assessment["status"]
    )
    if fmt == "markdown":
        # Indented literal block cannot be closed by a repository-controlled fence.
        summary = "\n".join(
            "    " + json.dumps([c.name, c.status, check_detail(c)], ensure_ascii=True)
            for c in r.checks
        )
        rows = "\n".join(
            "    "
            + json.dumps(
                [
                    f.id,
                    f.scanner,
                    f.weaknesses,
                    f.confidence,
                    f.evidence_class,
                    f.detection_method,
                    f.flow_indices,
                    f.severity,
                    f.title,
                    f.evidence.file,
                    f.evidence.line,
                    f.evidence.column,
                ],
                ensure_ascii=True,
            )
            for f in r.findings
        )
        return (
            f"# RepoAudit\n\n{decision}\n\n{exposure_note}\n\nLegacy overall: {r.status}\n\n## Exposure breakdown\n\n    {exposure_text.replace(chr(10), chr(10) + '    ')}\n\n## Experimental AI Semantic Review\n\n    {ai_text.replace(chr(10), chr(10) + '    ')}\n\n## Check coverage\n\n    {coverage_text(r).replace(chr(10), chr(10) + '    ')}\n\n{summary}\n\n## Findings\n\n{rows}\n\n## Full evidence record\n\n"
            + "\n".join("    " + line for line in data.split("\n"))
        )
    if fmt == "html":

        def table(headers: tuple[str, ...], rows: Sequence[tuple[str, ...]]) -> str:
            head = "".join("<th>" + html.escape(h) + "</th>" for h in headers)
            body = "".join(
                "<tr>"
                + "".join("<td>" + html.escape(col) + "</td>" for col in row)
                + "</tr>"
                for row in rows
            )
            return (
                "<table><thead><tr>"
                + head
                + "</tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )

        coverage = table(
            ("Check", "Status", "Detail"),
            [(c.name, c.status, check_detail(c)) for c in r.checks],
        )
        findings = table(
            (
                "Severity",
                "Signal",
                "Package",
                "Effective exposure / secret classification",
                "Evidence",
            ),
            [
                (
                    f.severity,
                    f.title,
                    (f.advisories[0].package + "@" + f.advisories[0].version)
                    if f.advisories
                    else "",
                    f.secret_classification
                    or (
                        str(
                            f.effective_exposure.get(
                                "effective_exposure", "UNDETERMINED"
                            )
                        )
                        + " · "
                        + str(f.effective_exposure.get("dependency_scope", "UNKNOWN"))
                        if f.advisories
                        else ""
                    ),
                    f"{f.evidence.file}:{f.evidence.line}"
                    + (f":{f.evidence.column}" if f.evidence.column else ""),
                )
                for f in sorted(
                    r.findings,
                    key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(
                        f.severity
                    ),
                )
            ],
        )
        imported = []
        for f in r.findings:
            for row in f.scanner_evidence:
                where = f"{f.evidence.file}:{f.evidence.line}"
                scanner = row.get("scanner")
                if scanner == "CodeQL" and isinstance(
                    flows := row.get("codeFlows"), list
                ):
                    level = " · ".join(
                        f"{k}={row[k]}"
                        for k in ("level", "problem_severity", "security_severity")
                        if row.get(k) is not None
                    )
                    location = row.get("location")
                    if (
                        isinstance(location, dict)
                        and location.get("start_column") is not None
                    ):
                        where += f":{location['start_column']}"
                        if location.get("end_column") is not None:
                            where += f"–{location['end_line']}:{location['end_column']}"
                    ordered = codeql_path_text(flows)
                    gaps = row.get("evidence_gaps")
                    gap_text = ", ".join(gaps) if isinstance(gaps, list) else ""
                    scanner_version = row["version"]
                elif scanner == "RepoAudit" and isinstance(
                    path := row.get("ordered_evidence"), list
                ):
                    level = str(row["level"])
                    ordered = " → ".join(
                        f"{p['indicator']} {p['file']}:{p['line']}" for p in path
                    )
                    gap_text = ""
                    scanner_version = r.configuration.get("engine", "Unknown")
                else:
                    continue
                imported.append(
                    (
                        f.id,
                        str(scanner),
                        str(row["rule_id"]),
                        str(scanner_version),
                        level,
                        where,
                        ordered,
                        gap_text or "—",
                    )
                )
        codeql_table = (
            (
                "<h2>Imported CodeQL evidence</h2>"
                + table(
                    (
                        "Finding",
                        "Scanner",
                        "Rule",
                        "Version",
                        "Level",
                        "Location",
                        "Ordered paths",
                        "Evidence gaps",
                    ),
                    imported,
                )
            )
            if imported
            else ""
        )
        go_rows = [
            (
                str(e.get("canonical_advisory")),
                str(e.get("official_severity")),
                str(e.get("effective_exposure")),
                ", ".join(map(str, observed)),
                ", ".join(map(str, affected)),
                str(e.get("production_import_evidence")),
                str(e.get("test_import_evidence")),
            )
            for f in r.findings
            if (e := f.effective_exposure)
            and isinstance((observed := e.get("observed_module_imports")), list)
            and isinstance((affected := e.get("affected_packages")), list)
        ]
        go_table = (
            table(
                (
                    "Advisory",
                    "Official severity",
                    "Effective exposure",
                    "Observed module imports",
                    "Affected packages",
                    "Production import hits",
                    "Test import hits",
                ),
                go_rows,
            )
            if go_rows
            else ""
        )
        dimensions = table(
            ("Dimension", "Analyzed / total", "Unit", "Limitation"),
            [
                (
                    name,
                    f"{c.analyzed} / {c.total if c.total is not None else 'unknown'}",
                    c.unit,
                    c.limitation,
                )
                for name, c in r.coverage.items()
            ],
        )
        endpoints = table(
            ("Classification", "Host"),
            [
                (group, item["host"] + " · " + item["location"])
                for group, items in sorted(endpoint_groups(r).items())
                for item in items[:12]
            ],
        )
        flows = table(
            ("Verification", "Source", "Sink", "Destination"),
            [
                (
                    f.verification,
                    f"{f.source.file}:{f.source.line}",
                    f"{f.sink.indicator} ({f.sink.file}:{f.sink.line})",
                    f.destination,
                )
                for f in r.flows
                if f.sink
            ][:80],
        )
        return (
            """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>RepoAudit</title><style>
            :root{color-scheme:dark}body{background:#16181c;color:#e4e4e2;font:16px/1.5 system-ui;margin:3vw auto;max-width:76rem;padding:1rem}h2,summary{color:#abc1b5}code,pre,td{overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#202328;padding:1em}table{width:100%;border-collapse:collapse}td,th{text-align:left;vertical-align:top;border-bottom:1px solid #383d42;padding:.45rem}th{color:#b9c4d0}details{margin:2rem 0}summary{cursor:pointer}</style><h1>RepoAudit</h1>"""
            + table(
                ("Assessment", "Decision"),
                [
                    *r.assessment.items(),
                    (
                        "Dependency advisory check",
                        str(r.dependency_assessment["status"]),
                    ),
                ],
            )
            + "<p>"
            + exposure_note
            + "</p>"
            + f"<h2>Legacy overall · {html.escape(r.status)}</h2><p>{html.escape(r.repository)}<br><code>{html.escape(r.commit_sha)}</code></p>"
            + f"<p>{len(r.findings)} findings · {len(r.domains)} referenced domains · {len(r.flows)} flow records</p>"
            + "<h2>Exposure breakdown</h2>"
            + table(
                ("Dimension", "Result"), [(k, str(v)) for k, v in breakdown(r).items()]
            )
            + "<h2>Experimental AI Semantic Review</h2><pre>"
            + html.escape(ai_text)
            + "</pre>"
            + go_table
            + "<h2>Source-to-sink evidence</h2>"
            + flows
            + codeql_table
            + "<h2>Check coverage</h2>"
            + "<pre>"
            + html.escape(coverage_text(r))
            + "</pre>"
            + coverage
            + "<h2>Coverage by dimension</h2>"
            + dimensions
            + "<h2>External endpoints</h2>"
            + endpoints
            + "<h2>Findings</h2>"
            + findings
            + "<details><summary>Full evidence record</summary><pre>"
            + html.escape(data)
            + "</pre></details></html>"
        )
    if fmt == "sarif":
        invocations = []
        coverage = obj["metadata"].get("scanner_coverage", {})
        if isinstance(coverage, dict) and isinstance(coverage.get("semgrep"), dict):
            semgrep = coverage["semgrep"]
            state = semgrep.get("analysis_status")
            if state in {"SCAN_FAILED", "PARTIAL_ANALYSIS", "TIMEOUT"}:
                invocations.append(
                    {
                        "executionSuccessful": False,
                        "toolExecutionNotifications": [
                            {
                                "level": "warning"
                                if state == "PARTIAL_ANALYSIS"
                                else "error",
                                "message": {
                                    "text": f"Semgrep {state}. See properties.metadata.scanner_coverage.semgrep for parser regions and coverage."
                                },
                            }
                        ],
                    }
                )
        results = [
            {
                "ruleId": f.id,
                "level": {
                    "CRITICAL": "error",
                    "HIGH": "error",
                    "MEDIUM": "warning",
                }.get(f.severity, "note"),
                "message": {"text": f.title},
                "properties": {
                    "scanner": f.scanner,
                    "cwe": f.weaknesses,
                    "confidence": f.confidence,
                    "detectionMethod": f.detection_method,
                    "evidenceClass": f.evidence_class,
                    "evidenceSha256": f.evidence.digest,
                    "flowIndices": f.flow_indices,
                    "recommendation": f.recommendation,
                    "analysisLimit": f.analysis_limit,
                },
                **(
                    {
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": quote(item.file)
                                                        },
                                                        "region": {
                                                            "startLine": item.line
                                                        },
                                                    }
                                                }
                                            }
                                            for item in [
                                                *f.supporting_evidence,
                                                f.evidence,
                                            ]
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                    if f.flow_indices
                    else {}
                ),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(f.evidence.file)},
                            "region": {
                                "startLine": f.evidence.line,
                                "endLine": f.evidence.line,
                                **(
                                    {"startColumn": f.evidence.column}
                                    if f.evidence.column
                                    else {}
                                ),
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "repoaudit/v1": legacy_fingerprint(f),
                    "repoaudit/v2": f.fingerprint,
                },
            }
            for f in r.findings
        ]
        return json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "RepoAudit",
                                "version": version("repoaudit"),
                            }
                        },
                        **({"invocations": invocations} if invocations else {}),
                        "columnKind": "unicodeCodePoints",
                        "results": results,
                        "properties": obj,
                    }
                ],
            },
            indent=2,
        )
    raise ValueError("invalid format")


def terminal_text(value: str) -> str:
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def terminal(r: Report) -> None:
    r = sanitized(r)
    console = Console(highlight=False, markup=False)
    console.print(
        Text(
            terminal_text(r.status + "  " + r.repository)
            + "\n"
            + terminal_text(f"{r.commit_sha}  ({r.revision_kind})"),
            style="bold",
        )
    )
    for label, value in r.assessment.items():
        console.print(label.replace("_", " ").title(), value)
    console.print("Dependency advisory check", str(r.dependency_assessment["status"]))
    if any(f.advisories for f in r.findings):
        console.print(EXPOSURE_NOTE + "\n" + display_section(breakdown(r)))
    for section in (
        "Experimental AI Semantic Review\n" + review_text(r),
        coverage_text(r),
    ):
        console.print(
            Text("\n".join(terminal_text(line) for line in section.split("\n")))
        )
    console.print(str(r.inventory), str(stats(r)))
    for c in r.checks:
        console.print(terminal_text(f"{c.name}: {c.status} {check_detail(c)}"))
    for f in sorted(
        r.findings,
        key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(f.severity),
    )[:20]:
        console.print(
            ascii(
                f"{f.severity} {f.title}  {f.evidence.file}:{f.evidence.line}  {f.secret_classification or f.effective_exposure.get('effective_exposure', '')}"
            )
        )
    console.print(
        f"{len(r.findings)} findings, {len(r.flows)} flows, {len(r.domains)} referenced domains. JSON includes all evidence."
    )
