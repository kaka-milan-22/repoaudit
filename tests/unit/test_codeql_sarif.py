import json

import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.codeql_sarif import import_codeql
from repoaudit.models import Report
from repoaudit.reporting import key, render


def location(line, path="a.js"):
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": path},
            "region": {"startLine": line},
        }
    }


def alert(*steps):
    return {
        "ruleId": "js/xss",
        "locations": [location(3)],
        "codeFlows": [
            {"threadFlows": [{"locations": [{"location": location(n)} for n in steps]}]}
        ],
    }


def document(results, **run):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "version": "2.27.6"}},
                "results": results,
                **run,
            }
        ],
    }


def read_report(tmp_path, data):
    sarif = tmp_path / "input.sarif"
    sarif.write_text(data if isinstance(data, str) else json.dumps(data))
    snapshot = Snapshot(repository="local", files={"a.js": "first\nsecond\nthird"})
    report = Report(
        repository="local", revision_kind="local", commit_sha="", configuration={}
    )
    import_codeql(sarif, snapshot, report)
    return report


def test_codeql_deduplicates_only_matching_paths(tmp_path):
    report = read_report(
        tmp_path, document([alert(1, 2, 3), alert(1, 2, 3), alert(2, 3)])
    )
    first, other = report.findings
    assert key(first) != key(other)
    receipt = report.metadata["codeql_sarif"]
    assert (receipt["records"], receipt["duplicates"], receipt["unique_findings"]) == (
        3,
        1,
        2,
    )
    (row,) = first.scanner_evidence
    assert [o["result_index"] for o in row["occurrences"]] == [0, 1]
    assert [s["role"] for s in row["codeFlows"][0]["threadFlows"][0]["locations"]] == [
        "source",
        "step",
        "sink",
    ]
    assert "source a.js:1 → step a.js:2 → sink a.js:3" in render(report, "html")


def test_missing_path_and_html_escape(tmp_path):
    report = read_report(
        tmp_path, document([{"ruleId": "<test>", "locations": [location(3)]}])
    )
    row = report.findings[0].scanner_evidence[0]
    assert row["evidence_gaps"] == ["no codeFlow"]
    html = render(report, "html")
    assert "Incomplete evidence: no codeFlow" in html
    assert "&lt;test&gt;" in html and "<test>" not in html
    assert report.checks[-1].execution_status == "UNKNOWN"


@pytest.mark.parametrize(
    "uri", ["../a.js", "%2e%2e/a.js", "https://example.com/a.js", "file:///a.js"]
)
def test_unmapped_locations(tmp_path, uri):
    broken = alert(1, 2, 3)
    broken["codeFlows"][0]["threadFlows"][0]["locations"][1]["location"] = location(
        1, uri
    )
    outside = {"ruleId": "js/xss", "locations": [location(1, uri)]}
    report = read_report(tmp_path, document([broken, outside]))
    receipt = report.metadata["codeql_sarif"]
    assert receipt["status"] == "PARTIAL"
    assert receipt["runs"][0]["unmapped"] == 1
    assert (
        "unmapped path step" in report.findings[0].scanner_evidence[0]["evidence_gaps"]
    )
    assert (
        read_report(tmp_path, document([outside])).metadata["codeql_sarif"]["status"]
        == "UNMAPPED"
    )


@pytest.mark.parametrize(
    "data,status,execution",
    [
        ("invalid", "FAILED", "UNKNOWN"),
        ({"version": "2.1.0", "runs": []}, "FAILED", "UNKNOWN"),
        (document([]), "EMPTY", "UNKNOWN"),
        (
            document([], invocations=[{"executionSuccessful": True}]),
            "EMPTY",
            "REPORTED_SUCCESS",
        ),
        (
            document([], invocations=[{"executionSuccessful": False}]),
            "EMPTY",
            "REPORTED_FAILURE",
        ),
    ],
)
def test_import_status_separate_from_execution(tmp_path, data, status, execution):
    report = read_report(tmp_path, data)
    assert report.metadata["codeql_sarif"]["status"] == status
    assert report.checks[-1].execution_status == execution
    assert not report.findings
