import asyncio
import json

import httpx
import pytest

from repoaudit import provider_adapter as wire
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.providers import SYSTEM, Answer, context, review
from repoaudit.review_context import source_line


@pytest.mark.parametrize(
    "route,param",
    [("responses", "max_output_tokens"), ("chat/completions", "max_completion_tokens")],
)
def test_openai_wire(route, param):
    c = Config(
        provider="openai",
        model="new-model",
        endpoint="https://api.openai.com/v1/" + route,
    )
    _, body = wire.request(c, {"evidence": {"1": {}}}, SYSTEM, Answer.model_json_schema)
    assert body[param] == c.max_tokens and body["store"] is False
    assert not {"tools", "temperature", "max_tokens"} & body.keys()
    schema = (
        body["text"]["format"]
        if route == "responses"
        else body["response_format"]["json_schema"]
    )
    assert schema["strict"] and set(schema["schema"]["properties"]) == set(
        schema["schema"]["required"]
    )


@pytest.mark.parametrize(
    "status,code,reason,retryable",
    [
        (401, None, "authentication_failure", False),
        (403, None, "permission_denied", False),
        (400, "unsupported_parameter", "unsupported_parameter", False),
        (404, "model_not_found", "model_not_found", False),
        (429, "insufficient_quota", "insufficient_quota", False),
        (429, None, "rate_limit", True),
    ],
)
def test_failure_allowlist(status, code, reason, retryable):
    result = wire.failure(
        status,
        json.dumps(
            {
                "error": {
                    "code": code,
                    "message": "private echo",
                    "param": "private echo",
                    "type": "private echo",
                }
            }
        ).encode(),
    )
    assert result["reason"] == reason and result["retryable"] is retryable
    assert "private echo" not in str(result)


@pytest.mark.parametrize(
    "obj,reason",
    [
        ({"status": "incomplete"}, "response_truncation"),
        (
            {
                "status": "completed",
                "output": [{"type": "message", "content": [{"type": "refusal"}]}],
            },
            "provider_refusal",
        ),
    ],
)
def test_response_terminal_states(obj, reason):
    with pytest.raises(wire.WireError, match=reason):
        wire.answer(obj, {"max_output_tokens": 32}, "openai")


def test_fatal_preflight_stops_batch(monkeypatch):
    s = Snapshot(
        "fixture",
        files={f"src{i}.py": 'import os\nx=os.getenv("EXAMPLE")' for i in range(6)},
    )
    r = analyze(s, "standard")
    calls = []

    def handle(req):
        calls.append(req.url)
        return httpx.Response(
            400,
            json={
                "error": {
                    "code": "unsupported_parameter",
                    "param": "temperature",
                    "message": "private echo",
                }
            },
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(handle), **kw),
    )
    asyncio.run(
        review(
            s,
            r,
            Config(
                provider="openai",
                model="fixture",
                endpoint="https://example.invalid/chat",
                allow_send=True,
                concurrency=6,
            ),
            True,
        )
    )
    stats = r.metadata["llm_usage"]
    assert (
        len(calls) == 1
        and stats["analysis_status"] == "FAILED"
        and stats["provider_failures"] == 1
    )
    assert "private echo" not in r.model_dump_json()
    assert len(r.findings) == 6


def test_go_import_and_context_redaction():
    source = 'package demo\nimport (\n "net/http"\n)\nfunc run(){\n password := "private-example"\n do(password)\n}'
    assert source_line("x.go", source, 3) == '"net/http"'
    assert "private-example" not in source_line("x.go", source, 6)
    assert "secret.example" not in source_line(
        "x.go", 'url := "https://user:pw@secret.example/path?token=xyz"', 1
    )


def test_persistence_import_and_subsequent_operation():
    prefix = 'package main\nimport "example.invalid/service/crontab"\n'

    def hits(text):
        return [
            f.evidence.line
            for f in analyze(
                Snapshot("fixture", files={"file.go": text}), "standard"
            ).findings
            if f.id == "RA-PERSIST"
        ]

    assert not hits(prefix)
    assert hits(
        prefix + 'func location() string {return "/etc/systemd/system/unit"}'
    ) == [3]


@pytest.mark.parametrize("replacement,expected", [("arg", True), ('"fixed"', False)])
def test_go_method_request_field_to_process_argument(replacement, expected):
    source = f"""package app
import ("net/http"; "os/exec")
type Runner struct {{}}
func (runner Runner) send(arg string) {{ exec.CommandContext(ctx,"echo",{replacement}).CombinedOutput() }}
func handler(req *http.Request, runner Runner) {{ runner.send(req.FormValue("field")) }}
"""
    r = analyze(Snapshot("fixture", files={"svc.go": source}), "deep")
    assert (
        any(
            f.status == "verified" and f.data_type == "HTTP request field"
            for f in r.flows
        )
        is expected
    )


def test_citations_bound_to_function_and_revision():
    src = 'import os\ndef previous():\n    return True\ndef configured():\n    return bool(os.getenv("EXAMPLE"))'
    snap = Snapshot("fixture", files={"module.py": src})
    r = analyze(snap, "standard")
    p = context(r.findings[0], snap, r)
    refs = p["evidence"]
    assert any(e["line"] == 4 for e in refs.values())
    assert all(e["line"] != 2 and len(e["digest"]) == 64 for e in refs.values())


def test_redaction_correlates_literals_only_inside_packet():
    snap = Snapshot(
        "fixture",
        files={
            "a.py": 'import os\ndef configured():\n    a=os.getenv("FAKE_VALUE_ONE")\n    b=os.getenv("FAKE_VALUE_TWO")\n    c=os.getenv("FAKE_VALUE_ONE")'
        },
    )
    report = analyze(snap, "standard")
    packet = context(report.findings[0], snap, report)
    blob = json.dumps(packet)
    assert "FAKE_VALUE" not in blob and "REDACTED_2" in blob
    lines = {row["line"]: row["code"] for row in packet["evidence"].values()}
    assert (
        lines[3].split("os.getenv")[1]
        == lines[5].split("os.getenv")[1]
        != lines[4].split("os.getenv")[1]
    )


def test_assessed_usage_excludes_reasoning_from_additional_total():
    counts, total, priced = wire.usage(
        {
            "usage": {
                "input_tokens": 40,
                "output_tokens": 80,
                "output_tokens_details": {"reasoning_tokens": 30},
                "input_tokens_details": {"cached_tokens": 12},
            }
        }
    )
    assert (
        total == 120
        and priced
        and counts["reasoning"] == 30
        and counts["cached_input"] == 12
    )


def test_gate_retains_candidate_and_duplicates():
    snap = Snapshot("fixture", files={"a.py": 'import os\nx=os.getenv("SYNTHETIC")'})
    report = analyze(snap, "standard")
    report.findings.append(report.findings[0])
    asyncio.run(review(snap, report, Config(), False, preview=True))
    assert len(report.findings) == 2 and len(report.semantic_reviews) == 1
    assert [v["status"] for v in report.metadata["semantic_admission"]] == [
        "REVIEW_ELIGIBLE",
        "DUPLICATE",
    ]
    assert report.metadata["llm_usage"]["requests_sent"] == 0


def test_advisory_cites_matched_go_declaration():
    from repoaudit.analysis import evidence
    from repoaudit.models import Advisory, Finding

    snap = Snapshot(
        "fixture",
        commit="0" * 40,
        files={
            "go.mod": "module github.com/example/app\nrequire example.invalid/lib v1.2.3",
            "main.go": 'package app\nimport "example.invalid/lib"',
        },
    )
    report = analyze(snap, "standard")
    f = Finding(
        id="fixture",
        severity="HIGH",
        confidence="HIGH",
        category="Known Vulnerability",
        title="Dependency advisory",
        recommendation="Review",
        evidence=evidence(
            "go.mod", 1, snap.files["go.mod"].splitlines()[0], "manifest"
        ),
        advisories=[
            Advisory(
                id="GO-2000-0000",
                package="example.invalid/lib",
                version="1.2.3",
                native_severity="HIGH",
                severity="HIGH",
                scanner="osv",
            )
        ],
        effective_exposure={"module_import_evidence": [{"file": "main.go", "line": 2}]},
    )
    packet = context(f, snap, report)
    assert packet["line"] == 2 and packet["advisory"]["official_severity"] == "HIGH"
    assert any(v["file"] == "main.go" for v in packet["evidence"].values())
