import asyncio

import pytest

from repoaudit import scanners as adapter
from repoaudit.acquisition import Snapshot
from repoaudit.advisories import correlate, exposure, identity, observations
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.coverage import finalize
from repoaudit.models import Advisory, Evidence, Finding
from repoaudit.secret_context import classify

MODULE = "example.org/crypto"


def signal(record):
    return Finding(
        id=record.scanner + "/" + record.id,
        category="Known Vulnerability",
        confidence="MEDIUM",
        severity=record.severity,
        title=record.id,
        recommendation="Review",
        evidence=Evidence(file="go.mod", line=1, digest="0" * 64, indicator=record.id),
        advisories=[record],
    )


def observation(scanner, id, version, aliases=()):
    return Advisory(
        ecosystem="go" if scanner == "osv-scanner" else "gomod",
        package=MODULE,
        version=version,
        scanner=scanner,
        id=id,
        aliases=list(aliases),
        native_severity="HIGH",
        severity="HIGH",
        affected_imports=[{"path": MODULE + "/transport", "symbols": ["Listen"]}],
    )


@pytest.mark.parametrize(
    "v",
    ["0.52.0", "0.0.0-20260102030405-abcdef012345", "1.0.0-rc.1", "2.0.0+incompatible"],
)
def test_go_identity(v):
    a = observation("trivy", "CVE-1", "v" + v)
    b = observation("osv-scanner", "GO-1", v, ["CVE-1"])
    assert identity(a) == identity(b)
    result = correlate(
        [
            signal(a),
            signal(b),
            signal(b.model_copy(update={"id": "GO-2", "aliases": []})),
            signal(b.model_copy(update={"version": "2.0.1"})),
        ]
    )
    assert len(result) == 3 and {r.version for r in result[0].advisories} == {
        "v" + v,
        v,
    }
    assert identity(a.model_copy(update={"ecosystem": "npm"}))[2] == "v" + v


def test_osv_retains_metadata():
    raw = {
        "id": "GO-1",
        "aliases": ["CVE-1"],
        "affected": [
            {
                "package": {"name": MODULE, "ecosystem": "Go"},
                "ranges": [{"events": [{"fixed": "1.3.0"}]}],
                "ecosystem_specific": {
                    "imports": [{"path": MODULE + "/transport", "symbols": ["Listen"]}]
                },
            }
        ],
    }
    doc = {
        "results": [
            {
                "source": {"path": "go.mod"},
                "packages": [
                    {
                        "package": {
                            "ecosystem": "Go",
                            "name": MODULE,
                            "version": "1.2.0",
                        },
                        "vulnerabilities": [raw],
                    }
                ],
            }
        ]
    }
    a = observations("osv-scanner", doc)[("go.mod", "GO-1")][0]
    assert a.provenance["scanner_record"] == raw and a.fixed_versions == ["1.3.0"]
    assert a.affected_imports[0]["symbols"] == ["Listen"]


@pytest.mark.parametrize(
    ("file", "pkg", "body", "tag", "state"),
    [
        ("main.go", "other", "t.Listen()", "", "REACHABILITY_UNKNOWN"),
        ("main.go", "transport", "t.Listen()", "", "AFFECTED_SYMBOL_REACHABLE"),
        ("unit_test.go", "transport", "t.Listen()", "", "POTENTIALLY_REACHABLE"),
        ("main_windows.go", "transport", "t.Listen()", "", "POTENTIALLY_REACHABLE"),
        (
            "main.go",
            "transport",
            "t.Listen()",
            "//go:build prod\n",
            "POTENTIALLY_REACHABLE",
        ),
        (
            "main.go",
            "transport",
            "t := Fake{}; t.Listen()",
            "",
            "POTENTIALLY_REACHABLE",
        ),
        (
            "main.go",
            "transport",
            "f := func(){ t.Listen() }; _ = f",
            "",
            "POTENTIALLY_REACHABLE",
        ),
    ],
)
def test_go_scope(file, pkg, body, tag, state):
    f = signal(observation("osv-scanner", "GO-1", "0.52.0"))
    files = {
        "go.mod": f"module example/app\nrequire {MODULE} v0.52.0 // indirect",
        file: f'{tag}package main\nimport t "{MODULE}/{pkg}"\nfunc main(){{{body}}}\n',
    }
    exposure(files, [f])
    e = f.effective_exposure
    assert (
        e["version_status"] == "MODULE_VERSION_MATCH"
        and e["dependency_relationship"] == "TRANSITIVE"
    )
    assert e["reachability"] == state and f.severity == "HIGH"
    if file.endswith("_test.go"):
        assert e["test_import_evidence"] == 1 and e["production_import_evidence"] == 0
    if pkg == "other":
        assert e["effective_exposure"] == "UNDETERMINED"


def test_local_transitive_import():
    f = signal(observation("osv-scanner", "GO-1", "0.52.0"))
    files = {
        "go.mod": f"module example/app\nrequire {MODULE} v0.52.0",
        "main.go": 'package main\nimport _ "example/app/service"',
        "service/service.go": f'package service\nimport _ "{MODULE}/transport"',
    }
    exposure(files, [f])
    assert (
        f.effective_exposure["import_evidence"][0]["on_main_import_graph"]
        and f.effective_exposure["reachability"] == "POTENTIALLY_REACHABLE"
    )


def test_secret_context():
    def kind(value):
        return classify(
            "suite_test.go",
            'func TestStorage(t *testing.T){\n const token="'
            + value
            + '"\n t.Errorf("mismatch")\n}',
            2,
            "generic-api-key",
        )[0]

    assert kind("abcdefghijklmnop0123456789") == "SYNTHETIC_TEST_SECRET"
    assert kind("ghp_" + "8x3DK7Vt0Jr4zWp9L6Mo2eBn5sQ1CyUi") == "POTENTIAL_SECRET"
    assert kind("your_api_key_here") == "PLACEHOLDER"
    assert (
        classify("docs.md", 'key="abcdefghijklmnop0123456789"', 1, "generic-api-key")[0]
        == "DOCUMENTATION_EXAMPLE"
    )


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (TimeoutError(), "TIMEOUT"),
        ((2, b""), "DOCKER_SOCKET_UNAVAILABLE"),
        ((0, b"{"), "INVALID_OUTPUT"),
    ],
)
def test_diagnostics(monkeypatch, result, reason):
    async def fake(args, timeout):
        if "run" not in args:
            return 0, b""
        if isinstance(result, Exception):
            raise result
        adapter.ERR.set(
            adapter.diagnostic(
                b"Cannot connect to the Docker daemon TOKEN=never-persist"
            )
        )
        return result

    monkeypatch.setattr(adapter, "capture", fake)
    monkeypatch.setattr(adapter.shutil, "which", lambda x: "/bin/docker")
    s = Snapshot("fixture", files={"doc.md": "example"})
    r = analyze(s, "standard")
    asyncio.run(
        adapter.scanners(
            s,
            r,
            Config(scanner_images={"scorecard": "scanner@sha256:" + "a" * 64}),
            True,
        )
    )
    check = next(x for x in r.checks if x.name == "scorecard")
    assert (
        check.failure_reason == reason
        and check.status == "FAILED"
        and check.duration_seconds is not None
    )
    assert "never-persist" not in check.model_dump_json()


def test_scorecard_individual_checks():
    rows = adapter.scorecard_checks(
        {
            "checks": [
                {"name": "A", "reason": "no dependencies found", "score": -1},
                {"name": "B", "reason": "insufficient data", "score": -1},
                {"name": "C", "reason": "policy finding", "score": 0},
            ]
        }
    )
    assert [(x["score"], x["status"]) for x in rows] == [
        (-1, "NOT_APPLICABLE"),
        (-1, "INCONCLUSIVE"),
        (0, "FINDINGS"),
    ]
    assert rows[0]["reason"] == "no dependencies found"


def test_entry_coverage_is_not_path_coverage():
    s = Snapshot("sample", files={"app.go": "package main\nfunc main(){ unknown() }"})
    r = analyze(s, "deep")
    finalize(r)
    assert r.coverage["sensitive_data_flow"].percentage == 100
    assert r.coverage["call_target_resolution"].percentage is None
    assert r.coverage["source_to_sink_resolution"].total is None


@pytest.mark.parametrize(
    ("why", "expected"),
    [
        ("no dependencies found", "NOT_APPLICABLE"),
        ("insufficient data", "INCONCLUSIVE"),
    ],
)
def test_clean_scorecard_exit_not_failure(monkeypatch, why, expected):
    import json

    async def fake(args, timeout):
        return 0, json.dumps(
            {"checks": [{"name": "Pinned-Dependencies", "score": -1, "reason": why}]}
        ).encode()

    monkeypatch.setattr(adapter, "capture", fake)
    monkeypatch.setattr(adapter.shutil, "which", lambda x: "/bin/docker")
    s = Snapshot("fixture", files={"main.go": "package main"})
    r = analyze(s, "standard")
    asyncio.run(
        adapter.scanners(
            s,
            r,
            Config(scanner_images={"scorecard": "scanner@sha256:" + "a" * 64}),
            True,
        )
    )
    check = next(x for x in r.checks if x.name == "scorecard")
    assert (check.execution_status, check.exit_code, check.failure_reason) == (
        "COMPLETED",
        0,
        None,
    )
    assert check.status == "SKIPPED"
    assert (
        check.individual_checks[0]["status"],
        check.individual_checks[0]["score"],
        check.individual_checks[0]["reason"],
    ) == (expected, -1, why)
