import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.advisories import correlate, exposure
from repoaudit.analysis import analyze
from repoaudit.models import Advisory, Evidence, Finding, Report
from repoaudit.providers import context
from repoaudit.reporting import render


def advisory(id, aliases, eco="cargo"):
    a = Advisory(
        id=id,
        aliases=aliases,
        ecosystem=eco,
        package="sample",
        version="1",
        scanner="test",
        native_severity="CRITICAL",
        severity="CRITICAL",
    )
    return Finding(
        id=id,
        title=id,
        category="Known Vulnerability",
        severity="CRITICAL",
        confidence="HIGH",
        evidence=Evidence(
            file="Cargo.lock", line=1, digest="0" * 64, indicator="Package match"
        ),
        recommendation="Review",
        advisories=[a],
    )


def test_alias_bridge_and_exposure():
    findings = correlate(
        [
            advisory("CVE-1", []),
            advisory("GHSA-2", []),
            advisory("OSV-3", ["CVE-1", "GHSA-2"]),
            advisory("CVE-1", [], "npm"),
        ]
    )
    assert len(findings) == 2 and len(findings[0].advisories) == 3
    exposure(
        {
            "Cargo.lock": '[[package]]\nname="sample"\nversion="1"',
            "Cargo.toml": '[dev-dependencies]\nsample="1"',
        },
        findings,
    )
    e = findings[0].effective_exposure
    assert (
        e["version_status"] == "AFFECTED_VERSION_CONFIRMED"
        and e["reachability"] == "REACHABILITY_UNKNOWN"
    )
    assert e["matching_manifest_declarations"] == ["Cargo.toml#dev-dependencies"]


def test_decisions_independent():
    r = Report(
        repository="test",
        commit_sha="a" * 40,
        revision_kind="local",
        configuration={},
        findings=[advisory("CVE-1", [])],
    )
    assert r.assessment["vulnerability_risk"] == "CRITICAL"
    assert r.assessment["malicious_behavior"] == "INSUFFICIENT_COVERAGE"
    assert r.assessment["recommended_action"] != "DO_NOT_EXECUTE"
    for fmt in ["json", "markdown", "html", "sarif"]:
        assert all(v in render(r, fmt) for v in r.assessment.values())


def test_commit_bound_context():
    s = Snapshot(
        "test", commit="a" * 40, files={"app.py": "import os\nos.system('date')"}
    )
    r = analyze(s, "standard")
    r.commit_sha = "b" * 40
    with pytest.raises(ValueError, match="revision"):
        context(r.findings[0], s, r)


@pytest.mark.parametrize("multiple", [False, True])
def test_rust_dyn_candidate_set(multiple):
    impl = 'impl Sink for First { fn write(&self,x:String){log::info!("{}",x);} }'
    if multiple:
        impl += impl.replace("First", "Second")
    source = (
        impl + ' fn launch(t:&dyn Sink){ t.write(std::env::var("TEST").unwrap()); }'
    )
    r = analyze(Snapshot("static", files={"lib.rs": source}), "deep")
    entries = r.metadata["rust_dispatch_sample"]
    assert len(entries[0]["candidates"]) == (2 if multiple else 1)
    assert not any(f.verification == "STATIC_PATH_VERIFIED" for f in r.flows)
    if not multiple:
        assert any(f.verification == "PARTIAL_PATH" for f in r.flows)


def test_artifact_policy_separate_from_source():
    from repoaudit.assessment import assess
    from repoaudit.integrity import Verification

    r = Report(
        repository="test", commit_sha="a" * 40, revision_kind="local", configuration={}
    )
    assert (
        assess(r, Verification(checksum="CHECKSUM_VERIFIED"))["supply_chain_integrity"]
        == "UNVERIFIED"
    )
    assert (
        assess(r, Verification(signature="VERIFICATION_FAILED"))["recommended_action"]
        == "DO_NOT_EXECUTE"
    )
    assert (
        assess(
            r,
            Verification(
                signature="SIGNATURE_VERIFIED", provenance="PROVENANCE_VERIFIED"
            ),
        )["supply_chain_integrity"]
        == "PARTIALLY_VERIFIED"
    )


def test_lock_graph_edges_do_not_prove_runtime():
    fs = {
        "Cargo.lock": '[[package]]\nname="consumer"\nversion="0"\ndependencies=["sample 1"]\n[[package]]\nname="sample"\nversion="1"\n',
        "Cargo.toml": "[target.'cfg(unix)'.build-dependencies]\nsample=\"1\"",
    }
    f = advisory("GHSA-1", [])
    exposure(fs, [f])
    assert f.effective_exposure["dependency_relationship"] == "DIRECT"
    assert f.effective_exposure["manifest_conditions"] == [
        "Cargo.toml#cfg(unix).build-dependencies"
    ]
    assert f.effective_exposure["production_inclusion"] == "UNKNOWN"


def test_cancel_managed_process():
    import asyncio
    import sys

    from repoaudit.scanners import capture

    async def cancel():
        running = asyncio.create_task(
            capture([sys.executable, "-I", "-c", "import time;time.sleep(60)"], 30)
        )
        await asyncio.sleep(0.05)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(running, 2)

    asyncio.run(cancel())


def test_verified_citations_do_not_establish_consent():
    import json

    from repoaudit.providers import annotation

    f = advisory("test", [])
    p = {
        "file": "read.py",
        "line": 1,
        "context": {"1": "send()"},
        "evidence": {"1": {"code": "send()"}},
    }
    a = {
        "file": "read.py",
        "line": 1,
        "quote": "send()",
        "assessment": "review",
        "classification": "EXPECTED_BEHAVIOR",
        "answers": [
            {"question": i, "observation": "Consent granted", "citation": "1"}
            for i in range(1, 9)
        ],
    }
    result = annotation(json.dumps(a), p, f)
    assert (
        result["verified_consent"] == "Unknown"
        and result["verified_call_path"] == "UNRESOLVED"
    )
    a["answers"][3]["citation"] = "88"
    with pytest.raises(ValueError, match="citation"):
        annotation(json.dumps(a), p, f)
