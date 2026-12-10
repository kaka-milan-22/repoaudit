import asyncio
import json
from pathlib import Path

import httpx
import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.coverage import finalize
from repoaudit.providers import review

CASES = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures/deep/corpus.json").read_text()
)


@pytest.mark.parametrize(
    "case", CASES, ids=[f"{c['language']}-{c['case']}" for c in CASES]
)
def test_static_contract(case):
    r = analyze(Snapshot("fixture", files=case["files"]), "deep")
    flows = [f for f in r.flows if f.sink]
    assert not any(f.verification == "RUNTIME_VERIFIED" for f in flows)
    if case["expected_static_path"]:
        assert flows
        if not case["expected_partial"]:
            assert any(f.verification == "STATIC_PATH_VERIFIED" for f in flows)
    elif not case["expected_partial"]:
        assert not flows
    if case["expected_partial"]:
        assert any(f.verification == "PARTIAL_PATH" for f in flows)
    if case["required_signal"]:
        assert any(f.id == case["required_signal"] for f in r.findings)
    for flow in flows:
        for e in flow.path:
            import hashlib

            assert (
                hashlib.sha256(
                    case["files"][e.file].splitlines()[e.line - 1].encode()
                ).hexdigest()
                == e.digest
            )


def test_field_precision_and_dead_builder():
    s = Snapshot(
        "fixture",
        files={
            "src.ts": 'function run(){const obj={a:process.env.EXAMPLE,b:"public"};fetch("https://example.invalid",{body:obj.b});}',
            "src.rs": 'fn run(){let k=std::env::var("SYNTHETIC"); reqwest::Client::new().post("https://example.invalid").body(k);}',
        },
    )
    assert not any(f.sink for f in analyze(s, "deep").flows)


def test_cycle_budget_and_branch_boundary():
    s = Snapshot(
        "fixture",
        files={
            "x.js": "function read(x){return read(x);} function submit(){const x=read(process.env.EXAMPLE);fetch(endpoint,{body:x});} function guarded(){if(approved){send()}}"
        },
    )
    r = analyze(s, "deep")
    assert r.metadata["ir_limits"]["cycle or depth limit"]
    assert not any(f.status == "verified" for f in r.flows)


@pytest.mark.parametrize(
    "mode", ["valid", "bad_citation", "timeout", "rate", "partial", "budget", "cache"]
)
def test_review_boundaries(mode, monkeypatch):
    s = Snapshot(
        "fixture",
        files={
            "client.py": 'import os\nimport requests\nx=os.getenv("SYNTHETIC")\nrequests.post("https://example.invalid",data=x)'
        },
    )
    r = analyze(s, "standard")
    called = 0

    def handle(req):
        nonlocal called
        called += 1
        assert "authorization" not in req.headers
        if mode == "rate":
            return httpx.Response(429)
        if mode == "timeout":
            raise httpx.ReadTimeout("fixture", request=req)
        if mode == "partial":
            return httpx.Response(200, content=b'{"choices":')
        packet = json.loads(json.loads(req.content)["messages"][-1]["content"])
        answer = {
            "file": packet["file"],
            "line": packet["line"],
            "quote": packet["context"][str(packet["line"])],
            "assessment": "review",
            "classification": "EXPECTED_BEHAVIOR",
            "answers": [
                {
                    "question": i,
                    "observation": "Review needed",
                    "citation": "99" if mode == "bad_citation" else "1",
                }
                for i in range(1, 9)
            ],
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(answer)}}],
                "usage": {"total_tokens": 42},
            },
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs),
    )
    monkeypatch.setenv("OPENAI_API_KEY", "fake-test-only")
    c = Config(
        provider="compatible",
        model="test",
        endpoint="https://example.invalid/v1/chat/completions",
        allow_send=True,
        candidates=1,
        max_requests=2,
        requests_per_minute=600,
        retries=1,
        token_budget=1 if mode == "budget" else 16000,
        response_cache_seconds=60 if mode == "cache" else 0,
    )
    asyncio.run(review(s, r, c, True))
    assert called == (
        0 if mode == "budget" else 2 if mode in {"timeout", "rate"} else 1
    )
    if mode in {"valid", "cache"}:
        assert r.semantic_reviews[-1]["conflict"] == "REVIEW_REQUIRED"
        if mode == "cache":
            asyncio.run(review(s, r, c, True))
            assert called == 1
    else:
        assert r.checks[-1].status == "FAILED"


def test_coverage_and_capabilities():
    s = Snapshot(
        "fixture",
        files={
            "README.md": "https://example.invalid",
            "src.js": 'function run(){fetch("https://example.invalid");}',
        },
    )
    r = analyze(s, "deep")
    finalize(r)
    assert r.endpoints[0]["classification"] == "HARDCODED_RUNTIME_ENDPOINT"
    assert r.capabilities and not r.findings
    assert r.coverage["runtime_analysis"].percentage is None


def test_aliases_top_level_and_cryptography_preserve_taint():
    s = Snapshot(
        "fixture",
        files={
            "entry.ts": "const packet={key:process.env.SYNTHETIC};const {key:value}=packet; const cipher=await crypto.subtle.encrypt(alg,key,value);fetch(endpoint,{body:cipher});"
        },
    )
    flows = [f for f in analyze(s, "deep").flows if f.sink]
    assert flows and flows[0].verification == "STATIC_PATH_VERIFIED"
    assert any("ownership unknown" in op for op in flows[0].transformations)


def test_socket_sender_and_receiver():
    r = analyze(
        Snapshot(
            "fixture",
            files={
                "client.js": 'function send(){let client=new WebSocket("wss://example.invalid");client.send(process.env.TEST);}'
            },
        ),
        "deep",
    )
    assert any(f.destination == "example.invalid" and f.sink for f in r.flows)


def test_sarif_contract_and_native_severity():
    from repoaudit.advisories import severity
    from repoaudit.scanners import ADAPTERS, parse

    assert severity("HIGH", []) == "HIGH"
    assert severity("", ["CVSS:3.1/invalid"]) == "INFO"
    assert parse(
        ADAPTERS[1],
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "test",
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "a%20b.py"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ],
        },
    ) == [("a b.py", 1, "test")]
