"""Verify the bundled Semgrep policy independently of repository-controlled input."""

import ast
import asyncio
import hashlib
import json
import os
import re
import shutil
from importlib.resources import files
from pathlib import Path
from typing import get_args

import pytest
import yaml

from repoaudit import scanners
from repoaudit import semgrep_policy as policy
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.models import Category, Severity

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = files("repoaudit").joinpath("semgrep")
MANIFEST = json.loads(BUNDLE.joinpath("manifest.json").read_bytes())
FIXTURES = ROOT / "tests/fixtures/semgrep"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def test_policy_integrity_and_guidance(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "semgrep.yaml").write_text("rules: []")
    first = policy.provenance()
    assert first["sha256"] == MANIFEST["sha256"] == digest(policy.policy_bytes())
    assert first["manifest_sha256"] == digest(
        BUNDLE.joinpath("manifest.json").read_bytes()
    )
    assert first["tested_semgrep"] == scanners.CATALOG["semgrep"]["version"]
    assert first["languages"] == ["go", "javascript", "python", "rust", "typescript"]
    assert first["version"] == MANIFEST["version"]
    assert first["sources"] == MANIFEST["sources"]
    for name, source in first["sources"].items():
        assert re.fullmatch("[0-9a-f]{40}", source["commit"])
        assert source["url"].startswith("https://")
        assert source["license"] in {"Apache-2.0", "MIT"}
        assert source["license_sha256"] == digest(
            BUNDLE.joinpath("LICENSE." + name).read_bytes()
        )
    rules = yaml.safe_load(policy.policy_bytes())["rules"]
    assert len({r["id"] for r in rules}) == len(rules) == first["rule_count"]
    assert (
        rules[0] == yaml.safe_load((FIXTURES / "v0211.yaml").read_bytes())["rules"][0]
    )
    for entry, raw in zip(MANIFEST["rules"], rules, strict=True):
        assert entry["id"] == raw["id"]
        assert re.fullmatch("[0-9a-f]{64}", entry["source_sha256"])
        assert entry["license"] == first["sources"][entry["license_source"]]["license"]
        assert entry["source"] in first["sources"]
        assert entry["risk"] in first["risks"]
        info = policy.rule_info(entry["id"])
        assert info == policy.rule_info("policy." + raw["id"])
        assert info.category in get_args(Category)
        assert info.severity in get_args(Severity)
        assert info.source_sha256 == entry["source_sha256"]
        assert info.source == entry["source"]
        assert list(info.cwe) == entry["cwe"]
        assert info.recommendation.strip()
        assert info.risk == entry["risk"]
        assert list(info.languages) == raw["languages"]
        assert not {"fix", "fix-regex", "validators"} & raw.keys()
    first["sources"].clear()
    assert policy.provenance()["sources"] == MANIFEST["sources"]


@pytest.mark.parametrize(
    "unknown",
    [
        "",
        "policy.",
        "other.dynamic-evaluation",
        "policy.policy.dynamic-evaluation",
        "unknown",
        None,
    ],
)
def test_unknown_rule_never_inherits_legacy_routing(unknown):
    with pytest.raises(ValueError, match="Unknown Semgrep"):
        policy.rule_info(unknown)


@pytest.mark.parametrize(
    "resource", ["manifest.json", "rules.yaml", "LICENSE.secgate", "LICENSE.gosec"]
)
def test_damaged_or_absent_policy_fails_closed(tmp_path, monkeypatch, resource):
    # A warm lookup cache must not bypass verification on staging.
    policy.rule_info("dynamic-evaluation")
    shutil.copytree(BUNDLE, tmp_path / "semgrep")
    monkeypatch.setattr(policy, "files", lambda _: tmp_path)
    path = tmp_path / "semgrep" / resource
    path.write_bytes(path.read_bytes() + b"\n")
    for read in (policy.policy_bytes, policy.provenance):
        with pytest.raises(ValueError, match="digest mismatch"):
            read()
    path.unlink()
    with pytest.raises(ValueError, match="unavailable"):
        policy.policy_bytes()


def test_scanner_rejects_out_of_policy_result(monkeypatch):
    async def capture(args, timeout):
        if "run" not in args:
            return 0, b""
        return 0, json.dumps(
            {
                "version": scanners.CATALOG["semgrep"]["version"],
                "paths": {"scanned": ["/scan/sample.py"]},
                "errors": [],
                "results": [
                    {
                        "path": "/scan/sample.py",
                        "start": {"line": 1, "col": 1},
                        "check_id": "external-canary.dynamic-evaluation",
                    }
                ],
            }
        ).encode()

    monkeypatch.setattr(scanners.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(scanners, "capture", capture)
    snap = Snapshot("synthetic", files={"sample.py": "pass\n"})
    report = analyze(snap, "standard")
    config = Config(scanner_images={"semgrep": scanners.CATALOG["semgrep"]["image"]})
    asyncio.run(scanners.scanners(snap, report, config, True))
    check = next(c for c in report.checks if c.name == "semgrep")
    assert check.status == "FAILED" and check.failure_reason == "INVALID_OUTPUT"
    assert "external-canary" not in report.model_dump_json()
    assert not any(f.id.startswith("semgrep/") for f in report.findings)


def pre_calibration_rules():
    raw = (FIXTURES / "pre-calibration.yaml").read_bytes()
    return {rule["id"]: rule for rule in yaml.safe_load(raw)["rules"]}


def test_local_adaptations_recorded_and_original_inputs_preserved():
    original = json.loads(
        (ROOT / "docs/v0.3.0/semgrep-benchmark-initial.json").read_bytes()
    )
    current = json.loads((ROOT / "docs/v0.3.0/semgrep-benchmark.json").read_bytes())
    assert original["fixtures"] == current["fixtures"]
    assert original["engine"] == current["engine"]
    assert original["samples"] == current["samples"] == 92
    assert original["policy_version"] != current["policy_version"]
    before = pre_calibration_rules()
    assert set(before) == {r["id"] for r in MANIFEST["rules"] if r.get("local_change")}
    for rule in yaml.safe_load(policy.policy_bytes())["rules"]:
        if rule["id"] in before:
            prior = before[rule["id"]]
            assert rule["mode"] == "taint"
            for key in ("id", "languages", "severity", "message"):
                assert rule[key] == prior[key]


def test_recorded_comparison_matches_policy_inputs():
    report = json.loads((ROOT / "docs/v0.3.0/semgrep-benchmark.json").read_bytes())
    assert report["policy_version"] == MANIFEST["version"]
    assert report["engine"] == scanners.CATALOG["semgrep"]
    assert report["manifest_sha256"] == policy.provenance()["manifest_sha256"]
    assert report["results"]["candidate"]["sha256"] == MANIFEST["sha256"]
    assert report["results"]["v0.2.11"]["sha256"] == digest(
        (FIXTURES / "v0211.yaml").read_bytes()
    )
    for name in ("cases.json", "boundaries.json"):
        assert report["fixtures"][name] == digest((FIXTURES / name).read_bytes())


def test_benchmark_keeps_pinned_sandbox_on_error(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import semgrep_benchmark as bench

    async def capture(command, timeout):
        assert timeout == 60
        assert {
            "--network=none",
            "--read-only",
            "--pull=never",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65532:65532",
            "--pids-limit=64",
            "--memory=1g",
            "--cpus=1",
            "/tmp:rw,noexec,nosuid,mode=1777,size=128m",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--config=/policy/semgrep.yaml",
            bench.PIN["image"],
        } <= set(command)
        mounts = [command[i + 1] for i, part in enumerate(command) if part == "-v"]
        assert mounts == [f"{tmp_path}/scan:/scan:ro", f"{tmp_path}/policy:/policy:ro"]
        assert (tmp_path / "policy/semgrep.yaml").read_bytes() == policy.policy_bytes()
        return 2, b"untrusted output"

    monkeypatch.setattr(bench, "capture", capture)
    (tmp_path / "policy").mkdir()
    with pytest.raises(RuntimeError, match="Semgrep exited 2") as error:
        asyncio.run(bench.run(["docker"], tmp_path, policy.policy_bytes(), {}))
    assert "untrusted output" not in str(error.value)


def test_labelled_corpus_covers_each_rule_language(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import semgrep_benchmark as bench

    samples = bench.corpus()
    extensions = {
        "go": "go",
        "python": "py",
        "rust": "rs",
        "javascript": "js",
        "typescript": "ts",
    }
    desired = {
        (rule["id"], extensions[language], positive)
        for rule in yaml.safe_load(policy.policy_bytes())["rules"]
        for language in rule["languages"]
        for positive in (True, False)
    }
    actual = [
        (sample.rule, name.split(".")[-1], sample.positive)
        for name, sample in samples.items()
        if sample.cohort == "cases"
    ]
    assert set(actual) == desired and len(actual) == len(desired)
    assert all(1 <= s.line <= len(s.text.splitlines()) for s in samples.values())
    assert bench.baseline(None) == (FIXTURES / "v0211.yaml").read_bytes()
    obj = {
        "version": bench.PIN["version"],
        "errors": [],
        "paths": {"scanned": ["/scan/cases_00_positive.py"]},
        "results": [
            {
                "path": "/scan/cases_00_positive.py",
                "check_id": "policy.dynamic-evaluation",
                "start": {"line": 1},
            }
        ],
    }
    result = bench.score(samples, obj)
    assert result["cases"]["TP"] == result["cases"]["TN"] == 0
    assert result["cases"]["FN"] == 1
    assert result["cases"]["unscanned_negative"] == len(desired) // 2
    assert result["unexpected"] == ["cases_00_positive.py:1 dynamic-evaluation"]
    obj["errors"] = [{"type": "PartialParsing"}]
    with pytest.raises(ValueError):
        bench.score(samples, obj)


@pytest.mark.skipif(
    not os.environ.get("REPOAUDIT_SEMGREP_SOURCES"),
    reason="requires staged upstream originals",
)
def test_reproduce_pinned_matching_clauses():
    """Read only named, staged originals. No clone, imports or upstream test execution."""
    root = Path(os.environ["REPOAUDIT_SEMGREP_SOURCES"])
    for name, source in MANIFEST["sources"].items():
        raw = (root / name / source["license_path"]).read_bytes()
        assert raw == BUNDLE.joinpath("LICENSE." + name).read_bytes()
    rules = yaml.safe_load(policy.policy_bytes())["rules"]
    for row, bundled in zip(MANIFEST["rules"], rules, strict=True):
        raw = (root / row["source"] / row["path"]).read_bytes()
        assert digest(raw) == row["source_sha256"]
        if row["source"] == "repoaudit":
            raw = next(
                node.value.encode()
                for node in ast.walk(ast.parse(raw))
                if isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.startswith("rules:\n- id: dynamic-evaluation")
            )
            assert raw == (FIXTURES / "v0211.yaml").read_bytes()
        (upstream,) = yaml.safe_load(raw)["rules"]
        assert upstream["id"] == row["source_id"]
        if row["source"] == "secgate":
            assert upstream["metadata"]["license"] == row["license"] == "MIT"
        if row["license_source"] == "gosec":
            assert b"Apache 2.0 (c) gosec" in raw
        upstream["id"] = row["id"]
        upstream.pop("metadata", None)
        if row["source"] != "repoaudit":
            upstream["message"] = row["risk"] + " review"
        if row.get("local_change"):
            assert pre_calibration_rules()[row["id"]] == upstream
        else:
            assert bundled == upstream


@pytest.mark.skipif(
    not os.environ.get("REPOAUDIT_INTEGRATION_STATE"),
    reason="requires locally pinned Semgrep",
)
def test_catalog_adapter_development_cases(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import semgrep_benchmark as bench

    samples = bench.corpus(include_variants=True)
    snap = Snapshot("synthetic", files={k: v.text for k, v in samples.items()})
    report = analyze(snap, "standard")
    config = Config(scanner_images={"semgrep": bench.PIN["image"]})
    asyncio.run(scanners.scanners(snap, report, config, True))
    check = next(c for c in report.checks if c.name == "semgrep")
    assert check.status == "FINDINGS"
    assert report.metadata["semgrep_policy"] == policy.provenance()
    assert report.metadata["scanner_attempts"]["semgrep"]["policy_sha256"] == digest(
        policy.policy_bytes()
    )
    assert report.metadata["scanner_coverage"]["semgrep"]["counts"]["ANALYZED"] == len(
        samples
    )
    observed = [f for f in report.findings if f.id.startswith("semgrep/")]
    expected = {path for path, sample in samples.items() if sample.positive}
    assert {f.evidence.file for f in observed} == expected
    assert len(observed) == len(expected)
    for finding in observed:
        sample = samples[finding.evidence.file]
        info = policy.rule_info(sample.rule)
        assert finding.id == "semgrep/policy." + sample.rule
        assert finding.evidence.line == sample.line
        assert finding.evidence.digest == digest(
            sample.text.splitlines()[sample.line - 1].encode()
        )
        assert finding.category == info.category
        assert finding.severity == info.severity
        assert finding.recommendation == info.recommendation
        assert finding.weaknesses == list(info.cwe)
        assert not finding.verified
