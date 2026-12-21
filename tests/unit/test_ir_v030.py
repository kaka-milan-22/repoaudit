"""All inputs are inert bytes. A static path says nothing about runtime intent."""

import hashlib
import json
from pathlib import Path

import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze

CASES = json.loads(
    (Path(__file__).parents[1] / "fixtures/deep/ir-v030.json").read_bytes()
)
SINKS = {
    "DNS": {"DNS lookup"},
    "HTTP": {"HTTP body", "HTTP request"},
    "WebSocket": {"network write"},
    "logging": {"logging"},
    "file write": {"file write"},
    "process argument": {"PROCESS argument"},
}


def deep(files):
    return analyze(Snapshot("synthetic", files=files), "deep")


@pytest.mark.parametrize("case", CASES, ids=[c["case"] for c in CASES])
def test_ir_contract(case):
    r = deep(case["files"])
    assert r.inventory["ir_failed"] == 0
    assert not r.metadata["security_resolution"]["budget_events"]
    assert r.metadata["security_resolution"]["runtime_reachability"] == "UNKNOWN"
    assert r.assessment["malicious_behavior"] != "CONFIRMED"
    paths = [f for f in r.flows if f.sink]
    assert bool(paths) == (case["expected_static_path"] or case["expected_partial"])
    for flow in paths:
        if case["expected_static_path"]:
            assert flow.verification == "STATIC_PATH_VERIFIED"
            assert flow.sink.indicator in SINKS[case["category"]]
        else:
            assert flow.verification == "PARTIAL_PATH"
        for evidence in flow.path:
            line = case["files"][evidence.file].splitlines()[evidence.line - 1]
            assert hashlib.sha256(line.encode()).hexdigest() == evidence.digest
        finding = next(
            f
            for f in r.findings
            if f.id in {"RA-FLOW", "RA-BOUNDARY"} and f.evidence == flow.sink
        )
        assert finding.verification == flow.verification
        assert finding.verified == case["expected_static_path"]
        assert finding.finding_class == "Sensitive Data Flow"


def test_first_observed_gap_does_not_imply_a_transfer():
    files = {
        "guard.go": """package demo
import ("os";"log")
func check() {
 value := os.Getenv("SAMPLE")
 if shouldLog() { log.Print(value) }
}
"""
    }
    r = deep(files)
    assert [f.verification for f in r.flows] == ["UNRESOLVED"]
    (row,) = r.metadata["ir_source_gap_sample"]
    assert row["source_line"] == 4
    assert row["first_observed_gap"] == {
        "file": "guard.go",
        "line": 5,
        "reason": "control barrier: if_statement",
    }
    assert r.metadata["security_resolution"]["ir_sources_without_sink"] == 1
    unresolved = deep(
        {
            "test.py": "import os, logging\ndef f(plugin):\n    logging.warning(plugin(os.getenv('SAMPLE')))\n"
        }
    )
    (row,) = unresolved.metadata["ir_source_gap_sample"]
    assert row["verification"] == "PARTIAL_PATH"
    assert row["first_observed_gap"]["reason"] == "unknown call target"
    assert (
        unresolved.metadata["security_resolution"]["ir_sources_with_only_partial_paths"]
        == 1
    )


def test_separate_same_line_positions_and_utf8_columns():
    line = 'function check(){const word="示例"; console.log(process.env.A); console.log(process.env.B);}'
    r = deep({"client.js": line})
    flows = [x for x in r.flows if x.sink]
    assert len(flows) == 2
    assert [f.sink.column for f in flows] == [
        line.index("console.log") + 1,
        line.rindex("console.log") + 1,
    ]
    assert [f.source.column for f in flows] == [
        line.index("process.env") + 1,
        line.rindex("process.env") + 1,
    ]
    assert r.metadata["security_resolution"]["observed_source_sink_pairs"] == 2
    assert (
        r.metadata["security_resolution"]["unresolved_tainted_or_ambiguous_call_sites"]
        == 0
    )


def test_python_ast_and_ir_do_not_duplicate_verified_sites():
    line = '    x="示例"; requests.post(url, data=os.getenv("A")); requests.post(url, data=os.getenv("B"))'
    r = deep({"client.py": "import os, requests\ndef check(url):\n" + line})
    assert len(r.flows) == 2
    assert [f.sink.column for f in r.flows] == [
        line.index("requests.") + 1,
        line.rindex("requests.") + 1,
    ]
    assert all(f.verification == "STATIC_PATH_VERIFIED" for f in r.flows)


def test_host_handle_only_and_unrelated_file_uses():
    source = """package demo
import ("os";"io";"log")
func check() {
 f, err := os.Open("virtual/.kube/config")
 if err != nil { return }
 log.Print(f)
}
"""
    r = deep({"read.go": source})
    assert not any(f.sink for f in r.flows)
    assert any(f.id == "RA-STORE-ACCESS" for f in r.capabilities)
    used = deep(
        {
            "read.go": source.replace(
                "log.Print(f)", "data, _ := io.ReadAll(f); log.Print(data)"
            )
        }
    )
    assert any(
        f.sink and f.source.line == 6 and f.verification == "STATIC_PATH_VERIFIED"
        for f in used.flows
    )


def test_call_and_return_evidence_survives_object_fields():
    case = next(
        c
        for c in CASES
        if c["case"] == "exported concise arrow and sibling object property"
    )
    (flow,) = [f for f in deep(case["files"]).flows if f.sink]
    assert flow.transformations == ["CALL wrap", "RETURN wrap"]


def test_linear_early_returns_and_bounded_forks():
    prefix = 'package demo\nimport ("os";"log")\nfunc check(err error) {\n value := os.Getenv("SAMPLE")\n'
    suffix = " log.Print(value)\n}\n"
    guards = "".join(" err=nextError(); if err != nil {return}\n" for _ in range(12))
    linear = deep({"check.go": prefix + guards + suffix})
    assert not linear.metadata["security_resolution"]["budget_events"]
    assert any(f.sink and len(f.transformations) == 12 for f in linear.flows)
    branching = "".join(f' if flag{i} {{ value="public" }}\n' for i in range(12))
    cut = deep({"check.go": prefix + branching + suffix})
    assert cut.metadata["ir_limits"]["branch budget"] > 0
    assert cut.metadata["security_resolution"]["budget_events"] > 0


def test_ir_source_gap_sample_is_bounded_and_withholds_source():
    lines = [f'    x = os.getenv("fixture_value_{i}")' for i in range(120)]
    r = deep({"sample.py": "import os\ndef inspect():\n" + "\n".join(lines)})
    assert len(r.metadata["ir_source_gap_sample"]) == 100
    assert r.metadata["security_resolution"]["ir_sources_without_sink"] == 120
    assert "fixture_value_" not in r.model_dump_json()


@pytest.mark.parametrize(
    "name, source",
    [
        (
            "check.go",
            """package demo
import ("log"; "os")
func check(err error) {
 value := "public"
 if err != nil { value := os.Getenv("SAMPLE"); _=value }
 log.Print(value)
}""",
        ),
        (
            "check.js",
            """function check(enabled, ready) {
 let value = "public";
 if (!enabled) {
    const value = process.env.SAMPLE;
    if (ready) { let value = "other"; }
 }
 console.log(value);
}""",
        ),
    ],
)
def test_branch_local_shadowing_does_not_escape(name, source):
    r = deep({name: source})
    assert r.metadata["security_resolution"]["observed_ir_sources"] == 1
    assert not any(f.sink for f in r.flows)
