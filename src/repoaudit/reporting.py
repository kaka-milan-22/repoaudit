import hashlib
import html
import json
from collections import Counter
from collections.abc import Sequence
from importlib.metadata import version
from urllib.parse import quote

from rich.console import Console
from rich.text import Text

from .models import Check, Finding, Report


def key(f: Finding) -> tuple[str, str, str]:
    package = f.advisories[0] if f.advisories else None
    identity = f.id + (f" {package.package}@{package.version}" if package else "")
    if package and package.canonical_purl:
        identity = (
            str(f.effective_exposure.get("canonical_advisory", f.id))
            + " "
            + package.canonical_purl
        )
    return identity, f.evidence.file, f.evidence.digest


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
    if c.failure_reason:
        parts.extend([c.failure_reason, c.sanitized_stderr, c.suggested_remediation])
    return " · ".join(p for p in parts if p)


def render(r: Report, fmt: str) -> str:
    obj = r.model_dump(mode="json")
    obj["risk_summary"] = stats(r)
    exposure_note = "Vulnerability risk includes official dependency severity. Application exploitability and production inclusion require separate reachability evidence."
    data = json.dumps(obj, ensure_ascii=True, indent=2)
    if fmt == "json":
        return data
    decision = "\n".join(
        f"{k.replace(chr(95), chr(32)).title()}    {v}" for k, v in r.assessment.items()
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
                [f.severity, f.title, f.evidence.file, f.evidence.line],
                ensure_ascii=True,
            )
            for f in r.findings
        )
        return (
            f"# RepoAudit\n\n{decision}\n\n{exposure_note}\n\nLegacy overall: {r.status}\n\n## Check coverage\n\n{summary}\n\n## Findings\n\n{rows}\n\n## Full evidence record\n\n"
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
                        if f.advisories
                        else ""
                    ),
                    f"{f.evidence.file}:{f.evidence.line}",
                )
                for f in sorted(
                    r.findings,
                    key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(
                        f.severity
                    ),
                )
            ],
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
            [(e["classification"], e["host"]) for e in r.endpoints[:40]],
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
            + table(("Assessment", "Decision"), list(r.assessment.items()))
            + "<p>"
            + exposure_note
            + "</p>"
            + f"<h2>Legacy overall · {html.escape(r.status)}</h2><p>{html.escape(r.repository)}<br><code>{html.escape(r.commit_sha)}</code></p>"
            + f"<p>{len(r.findings)} findings · {len(r.domains)} referenced domains · {len(r.flows)} flow records</p>"
            + go_table
            + "<h2>Source-to-sink evidence</h2>"
            + flows
            + "<h2>Check coverage</h2>"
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
        results = [
            {
                "ruleId": f.id,
                "level": {
                    "CRITICAL": "error",
                    "HIGH": "error",
                    "MEDIUM": "warning",
                }.get(f.severity, "note"),
                "message": {"text": f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(f.evidence.file)},
                            "region": {"startLine": f.evidence.line},
                        }
                    }
                ],
                "partialFingerprints": {
                    "repoaudit/v1": hashlib.sha256(repr(key(f)).encode()).hexdigest()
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
    if any(f.advisories for f in r.findings):
        console.print(
            "Known vulnerability severity includes module matches; application exposure is assessed separately."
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
