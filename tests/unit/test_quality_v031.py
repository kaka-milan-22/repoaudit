"""Safety, evidence, and execution status contracts for the paired evaluation."""

import json
from datetime import UTC, datetime

import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.assessment import database_window
from repoaudit.evidence_index import analysis_status, link_evidence
from repoaudit.models import Check
from repoaudit.projection import FileCoverage, Projection
from repoaudit.reporting import render


def test_semgrep_diagnostics_are_bounded_structured_and_fail_closed():
    obs = FileCoverage(Projection({"src.go": "package demo"}))
    obs.submitted = obs.confirmed = True
    error = {
        "type": ["PartialParsing", ["untrusted"]],
        "path": "/scan/src.go",
        "start": {"line": 7},
        "end": {"line": 9},
        "message": "untrusted",
    }
    obs.observe(
        "semgrep",
        {
            "paths": {"scanned": ["src.go"]},
            "errors": [error] * 258
            + [dict(error, path="/untrusted", type="untrusted")],
        },
        set(),
    )
    c = Check(name="semgrep", status="FAILED", failure_kind="SCANNER_DIAGNOSTICS")
    r = obs.receipt(c)
    assert r["counts"]["FAILED"] == 1 and r["omitted_diagnostics"] == 3
    assert r["diagnostics"][0] == {
        "type": "PartialParsing",
        "file_index": 0,
        "start_line": 7,
        "end_line": 9,
    }
    assert "untrusted" not in json.dumps(r)
    assert analysis_status(c, r, "UNKNOWN") == "PARTIAL_ANALYSIS"
    assert r["status"] == "FAILED" and c.outcome == "FAILED"


@pytest.mark.parametrize(
    ("status", "kind", "receipt", "expected"),
    [
        ("PASS", None, "ANALYZED", "NO_FINDINGS"),
        ("PASS", None, "UNSUPPORTED", "UNSUPPORTED"),
        ("PASS", None, "UNKNOWN", "PARTIAL_ANALYSIS"),
        ("FAILED", "TIMEOUT", "UNKNOWN", "TIMEOUT"),
        ("FAILED", "INVALID_JSON", "FAILED", "SCAN_FAILED"),
        ("FINDINGS", None, "ANALYZED", "FINDINGS"),
        ("SKIPPED", None, "SKIPPED", "SKIPPED"),
    ],
)
def test_run_outcome_and_coverage_are_separate(status, kind, receipt, expected):
    c = Check(name="semgrep", status=status, failure_kind=kind)
    assert analysis_status(c, {"status": receipt}, "UNKNOWN") == expected


def test_database_deadline_and_failure_precedence():
    t = datetime(2026, 1, 2, tzinfo=UTC)
    assert (
        database_window("2026-01-01T00:00Z", "2026-01-02T00:00Z", t) == "UPDATE_OVERDUE"
    )
    for start, end in [
        (None, None),
        ("bad", "bad"),
        ("2026-01-01T00:00", "2026-01-03T00:00"),
        ("2027-01-01T00:00Z", "2028-01-01T00:00Z"),
    ]:
        assert database_window(start, end, t) == "UNKNOWN"
    assert (
        database_window("2026-01-01T00:00Z", "2026-01-03T00:00Z", t)
        == "WITHIN_UPDATE_WINDOW"
    )
    c = Check(name="trivy", status="FINDINGS")
    assert (
        analysis_status(c, {"status": "UNKNOWN"}, "UPDATE_OVERDUE") == "DATABASE_STALE"
    )
    c.status = "FAILED"
    assert analysis_status(c, {"status": "FAILED"}, "UPDATE_OVERDUE") == "SCAN_FAILED"


def test_flow_ablation_preserves_raw_evidence_and_review_export():
    src = 'from flask import request\ndef read():\n    name=request.args.get("path")\n    return open(name).read()\n'
    snapshot = Snapshot("synthetic", files={"app.py": src})
    rules = analyze(snapshot, "deep", enable_flow=False)
    assert not rules.flows and not any(
        x.id.startswith("RA-WEB-") for x in rules.findings
    )
    flow = analyze(snapshot, "deep", enable_rules=False)
    link_evidence(flow)
    f = next(x for x in flow.findings if x.id.startswith("RA-WEB-"))
    assert f.flow_indices and f.weaknesses == ["CWE-22"] and f.evidence.line == 4
    assert f.detection_method == "STATIC_DATA_FLOW" and f.line_range == {
        "start": 4,
        "end": 4,
    }
    assert f.evidence_class == "CONFIRMED_STATIC_EVIDENCE"
    assert flow.assessment["malicious_behavior"] != "CONFIRMED"
    item = next(
        x
        for x in json.loads(render(flow, "sarif"))["runs"][0]["results"]
        if x["ruleId"] == f.id
    )
    assert item["properties"]["evidenceSha256"] == f.evidence.digest
    assert (
        item["codeFlows"][0]["threadFlows"][0]["locations"][-1]["location"][
            "physicalLocation"
        ]["region"]["startLine"]
        == 4
    )
    assert f.id in render(flow, "markdown") and "request.args.get" not in render(
        flow, "json"
    )
    f.verification = "PARTIAL_PATH"
    assert f.evidence_class == "INCOMPLETE_ANALYSIS"


def test_structural_parse_failures_are_observable():
    report = analyze(
        Snapshot(
            "fixture",
            files={"x.rs": "fn main() {", "x.go": "package (", "x.py": "if :"},
        ),
        "deep",
    )
    assert set(report.metadata["structured_analysis_gaps"]) == {"x.rs", "x.go", "x.py"}
    assert any(
        c.name == "structured source analysis" and c.status == "FAILED"
        for c in report.checks
    )


def test_nested_recovery_uses_only_the_first_safe_range():
    obs = FileCoverage(Projection({"app.ts": ""}))
    obs.confirmed = True
    region = {
        "path": "app.ts",
        "start": {"line": 8},
        "end": {"line": 10},
        "extra": "hidden",
    }
    obs.observe(
        "semgrep",
        {"errors": [{"path": "app.ts", "type": ["PartialParsing", [region, region]]}]},
        set(),
    )
    assert obs.diagnostics == [
        {
            "type": "PartialParsing",
            "file_index": 0,
            "region_count": 2,
            "start_line": 8,
            "end_line": 10,
        }
    ]


def test_stale_database_does_not_hide_nonexecution():
    for status in ("NOT_AVAILABLE", "SKIPPED"):
        c = Check(name="trivy", status=status)
        assert analysis_status(c, {"status": "SKIPPED"}, "UPDATE_OVERDUE") == "SKIPPED"


def test_no_incomplete_path_at_aggregate_budget(monkeypatch):
    from repoaudit import quality

    monkeypatch.setattr(quality, "MAX_FINDINGS", 64)
    text = 'from flask import request\ndef read():\n    return open(request.args.get("name"))\n'
    report = analyze(Snapshot("demo", files={"a.py": text, "b.py": text}), "deep")
    assert report.metadata["structured_analysis_gaps"] == {"b.py": "aggregate budget"}
    assert [f.evidence.file for f in report.findings if f.id == "RA-WEB-PATH"] == [
        "a.py"
    ]
