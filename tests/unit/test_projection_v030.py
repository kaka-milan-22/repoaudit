"""Inert input paths, verified mount contents and per-adapter coverage contracts."""

import asyncio
import json
import os
from pathlib import Path

import pytest

from repoaudit import scanners as adapters
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config


def projection_fixture():
    names = (
        "entry.py",
        ".hidden/a.py",
        ".ci/a.py",
        ".startup.py",
        ".bashrc",
        "semgrep_client.py",
        "trivy_adapter.py",
        "GitleaksAPI.go",
        "osv-scanner-parser.ts",
        "syft-internal.py",
        ".github/workflows/ci.yml",
        ".github/ci.py",
        ".semgrepignore",
        ".semgrep.yml",
        "a/trivy.yaml",
        ".gitleaks.toml",
        "osv-scanner.toml",
        "nested/.gitignore",
        "syft.yaml",
        "x.md",
    )
    return {
        name: "eval(sample)\n" if name.endswith(".py") else "ignored" for name in names
    }


def run(monkeypatch, files, outputs, *, inspect=None, disabled=()):
    images = {
        name: adapters.CATALOG[name]["image"]
        if name in {"semgrep", "gitleaks"}
        else name + "@sha256:" + "a" * 64
        for name in outputs
    }

    async def capture(args, timeout):
        if "run" not in args:
            return 0, b""
        name = next(name for name, image in images.items() if image in args)
        if inspect is not None:
            inspect(args)
        if isinstance(outputs[name], Exception):
            raise outputs[name]
        return 0, json.dumps(outputs[name]).encode()

    monkeypatch.setattr(adapters, "capture", capture)
    monkeypatch.setattr(adapters.shutil, "which", lambda _: "/usr/bin/docker")
    snap = Snapshot("fixture", files=files)
    report = analyze(snap, "standard")
    config = Config(
        scanner_images=images, disabled_scanners=list(disabled), scanner_parallelism=6
    )
    asyncio.run(adapters.scanners(snap, report, config, True))
    assert len(report.metadata["scanner_coverage"]) == 6
    for row in report.metadata["scanner_coverage"].values():
        assert sum(row["counts"].values()) == len(files)
    return report


def test_mount_keeps_hidden_sources_and_distinct_policy(monkeypatch):
    files = projection_fixture()
    files[".github/workflows/semgrep.yml"] = "name: Demo"
    files[".semgrep/subdir/rules.yaml"] = "policy-canary"
    files["a/.TrIvYIgNoRe"] = "policy-canary"
    files["nested/.GITLEAKSIGNORE"] = "policy-canary"
    files[".semgrepignore"] = "policy-canary"
    expected = set(files) - {
        ".semgrepignore",
        ".semgrep.yml",
        "a/trivy.yaml",
        ".gitleaks.toml",
        "osv-scanner.toml",
        "nested/.gitignore",
        "syft.yaml",
        ".semgrep/subdir/rules.yaml",
        "a/.TrIvYIgNoRe",
        "nested/.GITLEAKSIGNORE",
    }
    manifests = []

    def inspect(args):
        assert {
            "--read-only",
            "--network=none",
            "--user=65532:65532",
            "--pull=never",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=1g",
            "--cpus=1",
            "--pids-limit=64",
        } <= set(args)
        src = Path(
            next(v.removesuffix(":/scan:ro") for v in args if v.endswith(":/scan:ro"))
        )
        manifests.append(
            {p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()}
        )
        if "--config=/policy/semgrep.yaml" in args:
            assert "--verbose" in args and "--x-ignore-semgrepignore-files" in args
            policy = Path(
                next(
                    v.removesuffix(":/policy:ro")
                    for v in args
                    if v.endswith(":/policy:ro")
                )
            )
            assert "policy-canary" not in (policy / "semgrep.yaml").read_text()

    report = run(
        monkeypatch,
        files,
        {"semgrep": {"results": [], "errors": []}, "gitleaks": []},
        inspect=inspect,
    )
    assert manifests == [expected, expected]
    manifest = report.metadata["scanner_projection"]
    assert manifest["files"] == sorted(expected)
    assert set(manifest["excluded"]) == set(files) - expected
    assert all(manifest["excluded"].values())
    for name in ("semgrep", "gitleaks"):
        coverage = report.metadata["scanner_coverage"][name]
        assert (
            coverage["input"] == "scanner_projection.files"
            and coverage["delivery"] == "CONFIRMED"
        )
        assert coverage["status"] == "UNKNOWN" and coverage["counts"]["UNKNOWN"] == len(
            expected
        )
    assert "policy-canary" not in report.model_dump_json()


def test_position_aware_partial_parse_and_untrusted_diagnostics(monkeypatch):
    files = {
        name: "safe"
        for name in (
            "a.py",
            "b.py",
            "c.txt",
            "d.py",
            "e.bin",
            "f.go",
            "g.py",
            ".semgrep.yml",
        )
    }
    files["a.py"] = "é = 1; eval(sample); eval(other)\n"
    result = {
        "results": [
            {
                "path": "/scan/a.py",
                "start": {"line": 1, "col": col},
                "check_id": "policy.dynamic-evaluation",
            }
            for col in (9, 23, 9)
        ],
        "paths": {
            "scanned": ["./a.py", "/scan/b.py", "/scan/unknown-canary.py"],
            "skipped": [
                {"path": name, "reason": why}
                for name, why in [
                    ("b.py", "analysis_failed_parser_or_internal_error"),
                    ("d.py", "custom-canary"),
                    ("e.bin", "unsupported_extension"),
                    ("f.go", "wrong_language"),
                    ("g.py", "timeout"),
                ]
            ],
        },
        "errors": [
            {
                "path": "b.py",
                "type": ["PartialParsing", []],
                "message": "diagnostic-canary",
            }
        ],
    }
    report = run(monkeypatch, files, {"semgrep": result})
    assert [
        f.evidence.column for f in report.findings if f.id.startswith("semgrep/")
    ] == [8, 22]
    coverage = report.metadata["scanner_coverage"]["semgrep"]
    assert coverage["status"] == "FAILED" and coverage["unmapped_observations"] == 1
    assert set(coverage["counts"].values()) == {1} and len(coverage["counts"]) == 8
    assert "canary" not in report.model_dump_json()
    indices = {row["status"]: row["indices"] for row in coverage["dispositions"]}
    assert indices["FAILED"] == [1] and indices["ANALYZED"] == [0]


def test_gitleaks_keeps_each_position_without_raw_values(monkeypatch):
    files = {"a.txt": "prefix\r\né abc xyz\n", "b.md": "inert"}
    leaks = [
        {
            "File": "/scan/a.txt",
            "StartLine": 2,
            "StartColumn": column,
            "RuleID": "fixture-rule",
            "Secret": "secret-canary",
            "Match": "match-canary",
        }
        for column in (5, 9)
    ]
    report = run(monkeypatch, files, {"gitleaks": leaks})
    findings = [f for f in report.findings if f.id.startswith("gitleaks/")]
    assert [f.evidence.column for f in findings] == [3, 7]
    assert [f.scanner_evidence[0]["StartColumn"] for f in findings] == [5, 9]
    assert "canary" not in report.model_dump_json()
    counts = report.metadata["scanner_coverage"]["gitleaks"]["counts"]
    assert counts["ANALYZED"] == counts["UNKNOWN"] == 1


@pytest.mark.parametrize(
    "path,col",
    [("/scan/.semgrep.yaml", 1), ("/scan/../a.py", 1), ("a.py", 2), ("a.py", 999)],
)
def test_invalid_location_does_not_become_evidence(monkeypatch, path, col):
    result = {
        "results": [
            {
                "path": path,
                "start": {"line": 1, "col": col},
                "check_id": "dynamic-evaluation",
            }
        ],
        "errors": [],
    }
    report = run(
        monkeypatch, {"a.py": "é", ".semgrep.yaml": "ignored"}, {"semgrep": result}
    )
    assert report.metadata["scanner_coverage"]["semgrep"]["status"] == "FAILED"
    assert not any(f.id.startswith("semgrep/") for f in report.findings)


def test_package_receipts_cover_only_observed_files(monkeypatch):
    outputs = {
        "osv-scanner": {
            "results": [{"source": {"path": "/scan/requirements.txt"}, "packages": []}]
        },
        "trivy": {"SchemaVersion": 2, "Results": [{"Target": "requirements.txt"}]},
        "syft": {
            "artifacts": [
                {
                    "name": "fixture",
                    "version": "1",
                    "locations": [{"path": "/requirements.txt"}],
                }
            ]
        },
        "scorecard": {
            "checks": [
                {
                    "name": "Pinned-Dependencies",
                    "score": -1,
                    "reason": "no dependencies found",
                }
            ]
        },
    }
    report = run(
        monkeypatch, {"requirements.txt": "fixture==1", "a.py": "x=2"}, outputs
    )
    coverage = report.metadata["scanner_coverage"]
    for name in ("osv-scanner", "trivy", "syft"):
        assert coverage[name]["dispositions"][0]["indices"] == [1]
        assert (
            coverage[name]["counts"]["ANALYZED"]
            == coverage[name]["counts"]["UNKNOWN"]
            == 1
        )
    assert coverage["scorecard"]["counts"]["NOT_APPLICABLE"] == 2


def test_timeout_disabled_and_no_submission_are_distinct(monkeypatch):
    report = run(
        monkeypatch,
        {"a.py": "pass"},
        {"semgrep": TimeoutError(), "gitleaks": []},
        disabled=["gitleaks"],
    )
    coverage = report.metadata["scanner_coverage"]
    assert coverage["semgrep"]["counts"]["TIMEOUT"] == 1
    assert coverage["semgrep"]["delivery"] == "UNKNOWN"
    assert coverage["gitleaks"]["counts"]["SKIPPED"] == 1
    assert (
        coverage["gitleaks"]["input"] is None
        and coverage["gitleaks"]["delivery"] == "NOT_SENT"
    )
    assert coverage["gitleaks"]["default_reason"] == "DISABLED"
    assert coverage["trivy"]["default_reason"] == "NOT_CONFIGURED"
    report = run(monkeypatch, {".semgrep.yml": "ignored"}, {"semgrep": []})
    assert report.metadata["scanner_coverage"]["semgrep"]["status"] == "NOT_APPLICABLE"
    assert report.metadata["scanner_projection"]["files"] == []


def test_invalid_and_conflicting_paths_abort_before_mount(monkeypatch):
    from repoaudit.projection import Projection

    with pytest.raises(ValueError):
        Projection({"../escape.py": "text"})
    report = run(monkeypatch, {"a.py": "text", "a.py/file": "text"}, {"semgrep": []})
    coverage = report.metadata["scanner_coverage"]["semgrep"]
    assert coverage["delivery"] == "NOT_SENT" and coverage["counts"]["FAILED"] == 2


@pytest.mark.skipif(
    not os.environ.get("REPOAUDIT_INTEGRATION_STATE"),
    reason="requires prepared Semgrep image",
)
def test_offline_projection_with_catalog():
    snap = Snapshot("fixture", files=projection_fixture())
    report = analyze(snap, "standard")
    config = Config(scanner_images={"semgrep": adapters.CATALOG["semgrep"]["image"]})
    asyncio.run(adapters.scanners(snap, report, config, True))
    hits = {
        f.evidence.file
        for f in report.findings
        if f.id.endswith("/policy.dynamic-evaluation")
    }
    assert hits == {path for path in snap.files if path.endswith(".py")}
    assert len(report.metadata["scanner_projection"]["files"]) == 13
    receipt = report.metadata["scanner_coverage"]["semgrep"]
    assert receipt["delivery"] == "CONFIRMED"
    assert receipt["counts"]["ANALYZED"] == 10 and receipt["counts"]["UNKNOWN"] == 3
