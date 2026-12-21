"""Offline grammar controls. Never execute the projected text."""

import asyncio
import hashlib
import json
import os

import pytest

from repoaudit import scanners as scanners_module
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.evidence_index import analysis_status
from repoaudit.projection import FileCoverage, Projection
from repoaudit.reporting import render
from repoaudit.semgrep_recovery import fragments

TS = "class C {\n @(first, box.innerHTML = input) render(){}\n}\n"
GO = "package p\nfunc f(){ s:=Item{\n Value: new(convert(x,y)),\n}\n}"
SPAN = {"start": {"line": 2, "col": 9}, "end": {"line": 2, "col": 10}}
REG = {"file_index": 0, "start_line": 2, "start_col": 9, "end_line": 2, "end_col": 10}


def test_bound_and_validate_coordinates():
    obs = FileCoverage(Projection({"c.ts": TS}))
    spans = [
        {},
        dict(SPAN, path="bad"),
        dict(SPAN, start={"line": False, "col": 1}),
        dict(SPAN, end={"line": 1, "col": 1}),
    ] + [SPAN] * 513
    obs.observe(
        "semgrep",
        {"errors": [{"type": ["PartialParsing", spans], "path": "c.ts"}]},
        set(),
    )
    assert obs.parse_regions == [REG] * 508
    assert obs.omitted_regions == 9
    view, bounds = fragments({"c.ts": TS}, ["c.ts"], obs.parse_regions)
    assert view["c.ts"].splitlines()[1].startswith("  (first, box.innerHTML")
    assert bounds["c.ts", 2][0] == 3
    assert fragments(
        {"c.ts": "// comment\n// @(first, box.innerHTML = input)"}, ["c.ts"], [REG]
    ) == ({}, {})


def test_new_value_only_preserves_inside_expression():
    reg = dict(REG, start_line=3, end_line=3, start_col=22, end_col=23)
    view, bounds = fragments({"m.go": GO}, ["m.go"], [reg])
    assert view["m.go"].splitlines()[2].index("convert") == GO.splitlines()[2].index(
        "convert"
    )
    assert bounds["m.go", 3][0] == GO.splitlines()[2].index("(") + 1
    assert not fragments({"m.go": GO.replace("new", "read")}, ["m.go"], [reg])[0]


def scan(files):
    s = Snapshot("sample", files=files)
    r = analyze(s, "standard")
    c = Config(scanner_images={"semgrep": scanners_module.CATALOG["semgrep"]["image"]})
    asyncio.run(scanners_module.scanners(s, r, c, True))
    check = next(c for c in r.checks if c.name == "semgrep")
    cov = r.metadata["scanner_coverage"]["semgrep"]
    cov["analysis_status"] = analysis_status(check, cov, "UNKNOWN")
    return r, cov


@pytest.mark.parametrize("mode", ["FAILED", "TIMEOUT", "SCAN_FAILED", "NO_FINDINGS"])
def test_supplemental_error_never_erases_primary_or_certifies_success(
    monkeypatch, mode
):
    calls = 0

    async def capture(args, timeout):
        nonlocal calls
        if "run" not in args:
            return 0, b""
        calls += 1
        assert (
            "--network=none" in args
            and "--pull=never" in args
            and "--read-only" in args
        )
        if mode == "SCAN_FAILED":
            return 5, b""
        if mode == "NO_FINDINGS":
            return 0, b'{"results":[],"errors":[],"paths":{"scanned":["c.ts"]}}'
        if calls == 2:
            assert timeout < 45
            if mode == "TIMEOUT":
                raise TimeoutError
            return 0, b"invalid"
        return 0, json.dumps(
            {
                "errors": [
                    {
                        "path": "c.ts",
                        "type": ["PartialParsing", [SPAN]],
                        "message": "raw-secret",
                    }
                ],
                "results": [
                    {
                        "path": "c.ts",
                        "check_id": "policy.dynamic-evaluation",
                        "start": {"line": 2, "col": 11},
                    }
                ],
            }
        ).encode()

    monkeypatch.setattr(scanners_module, "capture", capture)
    monkeypatch.setattr(scanners_module.shutil, "which", lambda _: "/usr/bin/docker")
    r, cov = scan({"c.ts": TS})
    if mode in {"SCAN_FAILED", "NO_FINDINGS"}:
        assert cov["analysis_status"] == mode and calls == 1
        return
    assert calls == 2 and cov["analysis_status"] == "PARTIAL_ANALYSIS"
    assert r.metadata["scanner_attempts"]["semgrep"]["supplemental"]["status"] == mode
    for fmt in ("json", "sarif"):
        txt = render(r, fmt)
        assert (
            "raw-secret" not in txt
            and "PARTIAL_ANALYSIS" in txt
            and "policy.dynamic-evaluation" in txt
        )


@pytest.mark.skipif(
    not os.environ.get("REPOAUDIT_INTEGRATION_STATE"), reason="pinned Semgrep required"
)
def test_real_decorator_recovery_and_complete_control():
    control = "class C {\n render(){ box.innerHTML = input }\n}\n"
    for text, expected in ((TS, "PARTIAL_ANALYSIS"), (control, "FINDINGS")):
        r, cov = scan({"c.ts": text})
        assert cov["analysis_status"] == expected
        (f,) = [f for f in r.findings if f.id.startswith("semgrep/")]
        assert f.evidence.line == 2
        assert (
            f.evidence.digest
            == hashlib.sha256(text.splitlines()[1].encode()).hexdigest()
        )
        assert f.evidence.column == text.splitlines()[1].index("box") + 1
        if text == TS:
            assert f.verification == "PARTIAL_PATH"
            assert f.scanner_evidence[0]["scope"] == "isolated_expression"
            assert cov["counts"]["FAILED"] == 1
            assert (
                r.metadata["scanner_attempts"]["semgrep"]["supplemental"]["status"]
                == "PARSED_FRAGMENTS"
            )


def test_sarif_invocation_reports_partial_analysis():
    r = analyze(Snapshot("sample", files={"m.ts": TS}), "standard")
    r.metadata["scanner_coverage"] = {
        "semgrep": {"analysis_status": "PARTIAL_ANALYSIS", "parse_regions": [REG]}
    }
    run = json.loads(render(r, "sarif"))["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["properties"]["metadata"]["scanner_coverage"]["semgrep"][
        "parse_regions"
    ] == [REG]
    assert (
        "PARTIAL_ANALYSIS"
        in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
    )


@pytest.mark.parametrize("start,end", [("/*", "*/"), ("Content: `", "`,")])
def test_recovery_does_not_read_go_comments_or_raw_literals_as_calls(start, end):
    text = GO.replace("Item{", "Item{" + start).replace("\n}", "\n" + end + "\n}")
    reg = dict(REG, start_line=3, end_line=3, start_col=22, end_col=23)
    assert not fragments({"m.go": text}, ["m.go"], [reg])[0]
