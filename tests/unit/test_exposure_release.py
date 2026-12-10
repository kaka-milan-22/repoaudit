import asyncio
import json

import pytest

from repoaudit import scanners as adapter
from repoaudit.acquisition import Snapshot
from repoaudit.advisories import correlate, exposure
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.coverage import endpoint_class, separate_capabilities
from repoaudit.models import Advisory, Evidence, Finding
from repoaudit.reporting import breakdown, render, review_text


def advisory(pkg="child", version="1", severity="CRITICAL"):
    return Finding(
        id="OSV/SYNTH",
        category="Known Vulnerability",
        title="Synthetic advisory",
        confidence="MEDIUM",
        severity=severity,
        evidence=Evidence(
            file="package-lock.json", line=1, digest="a" * 64, indicator="SYNTH"
        ),
        recommendation="Inspect reachability.",
        advisories=[
            Advisory(
                scanner="osv-scanner",
                id="GHSA-SYNTH",
                aliases=["CVE-SYNTH"],
                package=pkg,
                version=version,
                ecosystem="npm",
                severity=severity,
                native_severity=severity,
            )
        ],
    )


def classify(rows, manifest=None, **kwargs):
    files = {
        "package.json": json.dumps(manifest or {}),
        "package-lock.json": json.dumps({"packages": rows}),
    }
    f = advisory(**kwargs)
    exposure(files, [f])
    assert f.effective_exposure["official_severity"] == f.severity
    assert f.effective_exposure["runtime_exposure"] == "UNDETERMINED"
    assert f.effective_exposure["artifact_inclusion"] == "NOT_VERIFIED"
    return f


@pytest.mark.parametrize(
    "group,scope",
    [
        ("dependencies", "PRODUCTION"),
        ("devDependencies", "DEVELOPMENT"),
        ("optionalDependencies", "OPTIONAL"),
        ("peerDependencies", "PRODUCTION"),
    ],
)
def test_direct_manifest(group, scope):
    root = {group: {"child": "1"}}
    e = classify(
        {"": root, "node_modules/child": {"version": "1"}}, root
    ).effective_exposure
    assert e["dependency_scope"] == [scope] and e["dependency_relationship"] == "DIRECT"
    assert e["dependency_instances"][0]["manifest_evidence"] == [
        f"package.json#{group}/child"
    ]


def test_shared_hoisted_transitive_and_build_evidence():
    root = {"devDependencies": {"tool": "1"}, "dependencies": {"app": "1"}}
    rows = {
        "": root,
        "node_modules/tool": {
            "version": "1",
            "bin": {"compile": "bin.js"},
            "dependencies": {"child": "1"},
        },
        "node_modules/app": {"version": "1", "dependencies": {"child": "1"}},
        "node_modules/child": {"version": "1", "devOptional": True},
    }
    f = classify(rows, {"scripts": {"build": "compile build"}})
    assert f.effective_exposure["dependency_scope"] == [
        "BUILD_TIME",
        "DEVELOPMENT",
        "PRODUCTION",
    ]
    assert f.effective_exposure["dependency_instances"][0]["paths"]["BUILD_TIME"] == (
        ".",
        "node_modules/tool",
        "node_modules/child",
    )
    r = analyze(Snapshot("fixture"), "standard")
    r.findings = [f]
    assert (
        breakdown(r)["official_advisory_risk"] == "CRITICAL"
        and r.assessment["vulnerability_risk"] == "CRITICAL"
    )


def test_workspace_link_nested_version_and_unknown():
    rows = {
        "": {"devDependencies": {"tool": "*"}},
        "node_modules/tool": {"link": True, "resolved": "packages/tool"},
        "packages/tool": {
            "name": "tool",
            "version": "1",
            "dependencies": {"child": "2"},
        },
        "packages/tool/node_modules/child": {"version": "2", "os": ["linux"]},
        "node_modules/child": {"version": "1", "devOptional": True},
    }
    known = classify(rows, version="2").effective_exposure
    assert "PLATFORM_SPECIFIC" in known["dependency_scope"]
    assert known["dependency_instances"][0]["paths"]["DEVELOPMENT"] == (
        ".",
        "packages/tool",
        "packages/tool/node_modules/child",
    )
    assert classify(rows).effective_exposure["dependency_scope"] == ["UNKNOWN"]
    assert classify({}).effective_exposure["dependency_instances"] == []


def test_explicit_alias_public_registry_provenance():
    f = advisory()
    g = advisory()
    f.advisories[0].purl = "pkg:npm/child@1?source=PUBLIC_REGISTRY"
    g.advisories[0].id = "CVE-SYNTH"
    g.advisories[0].scanner = "trivy"
    merged = correlate([f, g])
    assert len(merged) == 1 and len(merged[0].advisories) == 2
    g.advisories[0].purl = "pkg:npm/child@1?repository_url=private"
    assert len(correlate([f, g])) == 2


@pytest.mark.parametrize(
    "output,kind,status",
    [
        ({"SchemaVersion": 2, "ArtifactType": "filesystem"}, None, "SKIPPED"),
        ({"SchemaVersion": 3}, "UNSUPPORTED_SCHEMA", "FAILED"),
        (b"not JSON", "INVALID_JSON", "FAILED"),
        (b'{"Results":[', "OUTPUT_TRUNCATED", "FAILED"),
        (adapter.OutputLimit(), "OUTPUT_LIMIT_EXCEEDED", "FAILED"),
        (TimeoutError(), "TIMEOUT", "FAILED"),
        (
            {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-SYNTH",
                                "PkgName": "child",
                                "Severity": "HIGH",
                                "future": 1,
                            },
                            {},
                        ],
                    }
                ],
            },
            "ADAPTER_PARSE_FAILED",
            "FAILED",
        ),
    ],
)
def test_scanner_protocol(monkeypatch, output, kind, status):
    async def fake(args, timeout):
        if "run" not in args:
            return 0, b""
        if isinstance(output, Exception):
            raise output
        adapter.ERR.set(adapter.diagnostic(b"private unrecognized content"))
        return 0, output if isinstance(output, bytes) else json.dumps(output).encode()

    monkeypatch.setattr(adapter, "capture", fake)
    monkeypatch.setattr(adapter.shutil, "which", lambda x: "/bin/docker")
    s = Snapshot("fixture", files={"package-lock.json": "{}"})
    r = analyze(s, "standard")
    asyncio.run(
        adapter.scanners(
            s, r, Config(scanner_images={"trivy": "scanner@sha256:" + "a" * 64}), True
        )
    )
    check = next(c for c in r.checks if c.name == "trivy")
    assert check.failure_kind == kind and check.status == status
    assert "private unrecognized content" not in check.model_dump_json()
    if kind == "ADAPTER_PARSE_FAILED":
        assert check.rejected_records == 1 and any(f.advisories for f in r.findings)


@pytest.mark.parametrize(
    "expr,kind,is_capability",
    [
        (
            "ctx.decodeAudioData(Uint8Array.from(atob(input), map).buffer)",
            "AUDIO_DECODING",
            True,
        ),
        ("JSON.parse(atob(input))", "SERIALIZATION", True),
        ("eval(JSON.parse(atob(input)))", "OBFUSCATED_EXECUTABLE_PAYLOAD", False),
        ("unknown(atob(input))", "UNKNOWN", False),
    ],
)
def test_decode_consumer(expr, kind, is_capability):
    report = analyze(Snapshot("fixture", files={"sample.ts": expr}), "standard")
    separate_capabilities(report)
    row = next(f for f in report.findings + report.capabilities if f.id == "RA-OBF")
    assert (
        row.classification_basis == kind
        and (row in report.capabilities) == is_capability
    )


def test_contextual_endpoint():
    assert (
        endpoint_class(
            "app.ts", 'a:"https://example.invalid"', 'const providerUrls = {a:"'
        )
        == "CONFIGURABLE_ENDPOINT"
    )
    assert endpoint_class("app.ts", '"https://api.openai.com"') == "UNKNOWN"
    assert (
        endpoint_class(
            "package-lock.json", '"resolved":"https://registry.npmjs.org/sample"'
        )
        == "PACKAGE_REGISTRY"
    )


def test_semantic_rendering_preserves_rating():
    r = analyze(Snapshot("fixture", files={}), "standard")
    before = r.assessment
    r.semantic_reviews = [
        {
            "finding_id": "TEST",
            "classification": "EXPECTED_BEHAVIOR",
            "explanation": "<script>example</script>",
            "file": "a.js",
            "line": "9",
            "validation_status": "PASSED",
        }
    ]
    assert "EXPECTED_BEHAVIOR" in review_text(r) and r.assessment == before
    assert "&lt;script&gt;" in render(r, "html")
    assert "## Experimental AI Semantic Review" in render(r, "markdown")
    assert (
        json.loads(render(r, "json"))["ai_semantic_review"]["annotations"]
        == r.semantic_reviews
    )


@pytest.mark.parametrize(
    "case,status",
    [
        ("valid", "PASSED"),
        ("insufficient", "PASSED"),
        ("bad_citation", "REJECTED"),
        ("provider", "PROVIDER_FAILURE"),
    ],
)
def test_semantic_reporting_protocol(case, status, monkeypatch):
    import httpx

    from repoaudit.providers import review

    snap = Snapshot("fixture", files={"a.py": 'import os\nx = os.getenv("SYNTHETIC")'})
    r = analyze(snap, "standard")
    before = r.assessment.copy()

    def handle(req):
        if case == "provider":
            return httpx.Response(503)
        packet = json.loads(json.loads(req.content)["messages"][-1]["content"])
        ans = {
            "file": packet["file"],
            "line": packet["line"],
            "quote": packet["context"][str(packet["line"])]
            if case != "bad_citation"
            else "invented",
            "assessment": "insufficient" if case == "insufficient" else "review",
            "classification": "INSUFFICIENT_EVIDENCE"
            if case == "insufficient"
            else "SECURITY_WEAKNESS",
            "confidence": "LOW",
            "explanation": "Inspect the caller.",
            "limitations": "Caller not resolved.",
            "attack_preconditions": "Unknown",
            "answers": [
                {
                    "question": i,
                    "observation": "Unknown",
                    "citation": next(iter(packet["evidence"])) if i == 1 else None,
                }
                for i in range(1, 9)
            ],
        }
        return httpx.Response(
            200, json={"choices": [{"message": {"content": json.dumps(ans)}}]}
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(handle), **kw),
    )
    asyncio.run(
        review(
            snap,
            r,
            Config(
                provider="compatible",
                model="fixture",
                endpoint="http://localhost/chat",
                allow_send=True,
                retries=0,
                candidates=1,
            ),
            True,
        )
    )
    a = r.semantic_reviews[0]
    assert a["validation_status"] == status and a["finding_id"] and a["evidence_digest"]
    usage = r.metadata["llm_usage"]
    assert usage["requests_sent"] == 1 and usage["candidate_count"] == 1
    assert (
        usage["provider_reported_tokens"] is None
        and usage["estimated_cost_usd"] is None
    )
    assert usage["insufficient_evidence"] == (case == "insufficient")
    assert usage["rejected_annotations"] == (case == "bad_citation")
    assert usage["provider_failures"] == (case == "provider")
    assert r.assessment == before
    if case == "valid":
        assert "Inspect the caller." in render(r, "markdown")


def test_export_redacts_secrets_and_preserves_classifications():
    r = analyze(Snapshot("fixture", files={}), "standard")
    secret = "ghp_" + "q" * 36
    r.semantic_reviews = [{"explanation": "Bearer " + secret}]
    r.metadata["nested"] = {"password": secret}
    for fmt in ("json", "markdown", "html", "sarif"):
        assert secret not in render(r, fmt)
    assert json.loads(render(r, "json"))["assessment"] == r.assessment


def test_test_command_and_optional_flags():
    rows = {
        "": {"devDependencies": {"child": "1"}},
        "node_modules/child": {
            "version": "1",
            "bin": {"check": "cli.js"},
            "optional": True,
            "hasInstallScript": True,
        },
    }
    e = classify(rows, {"scripts": {"test": "check"}}).effective_exposure
    instance = e["dependency_instances"][0]
    assert (
        instance["observed_script_scope"] == "TEST_ONLY"
        and instance["flags"]["hasInstallScript"]
    )
    assert e["test_exposure"] == "UNDETERMINED" and "OPTIONAL" in e["dependency_scope"]
