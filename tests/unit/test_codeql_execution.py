import json
import subprocess

import pytest
from typer.testing import CliRunner

from repoaudit import codeql_runner as runner
from repoaudit.acquisition import Snapshot
from repoaudit.cli import app
from repoaudit.models import Report


@pytest.mark.parametrize(
    "scenario,status,kind",
    [
        ("alert", "FINDINGS", None),
        ("empty", "PASS", None),
        ("create", "FAILED", "DATABASE_CREATE_FAILED"),
        ("analyze", "FAILED", "ANALYSIS_FAILED"),
        ("timeout", "FAILED", "TIMEOUT"),
        ("no_pack", "NOT_AVAILABLE", "QUERY_PACK_MISSING"),
        ("no_cli", "NOT_AVAILABLE", "CLI_MISSING"),
    ],
)
def test_local_execution(tmp_path, monkeypatch, scenario, status, kind):
    cli = tmp_path / "codeql"
    monkeypatch.setattr(
        runner.shutil,
        "which",
        lambda *a, **k: None if scenario == "no_cli" else str(cli),
    )
    pack = tmp_path / "qlpacks" / runner.PACK / runner.PACK_VERSION
    if scenario != "no_pack":
        suite = pack / runner.SUITE
        suite.parent.mkdir(parents=True)
        suite.touch()
        (pack / "qlpack.yml").write_text(
            "name: codeql/javascript-queries\nversion: 2.5.2\n"
        )
    roots = []

    def command(args, root, timeout, output):
        roots.append(root)
        if args[1] == "version":
            output.write(b'{"version":"2.27.6"}')
        elif args[2] == "create":
            assert "--build-mode=none" in args
            assert list((root / "source").iterdir()) == [root / "source/a.js"]
            return int(scenario == "create")
        else:
            assert args[2] == "analyze" and str(suite) in args
            assert "--no-download" in args and "--threat-model=default" in args
            if scenario == "timeout":
                raise subprocess.TimeoutExpired(args, timeout)
            if scenario == "analyze":
                return 1
            loc = {
                "physicalLocation": {
                    "artifactLocation": {"uri": "a.js"},
                    "region": {"startLine": 1},
                }
            }
            results = (
                []
                if scenario == "empty"
                else [{"ruleId": "js/xss", "locations": [loc]}]
            )
            (root / "results.sarif").write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {"tool": {"driver": {"name": "CodeQL"}}, "results": results}
                        ],
                    }
                )
            )
        return 0

    monkeypatch.setattr(runner, "command", command)
    report = Report(
        repository="local", commit_sha="", revision_kind="local", configuration={}
    )
    runner.run_codeql(
        Snapshot(
            "local",
            files={
                "a.js": "let a",
                "package.json": "{}",
                "../escape.js": "x",
                "node_modules/tool/index.js": "x",
            },
        ),
        report,
        1,
    )
    check = report.checks[0]
    assert (check.status, check.failure_kind) == (status, kind)
    assert all(not p.exists() for p in roots)
    assert len(report.findings) == int(scenario == "alert")
    if scenario == "empty":
        assert check.execution_status == "SUCCESS_EMPTY"


def test_cli_conflict():
    result = CliRunner().invoke(
        app, ["scan", ".", "--codeql", "--codeql-sarif", "old.sarif"]
    )
    assert result.exit_code == 2 and "cannot be used together" in result.output


@pytest.mark.parametrize(
    "case,expected,code,reason",
    [
        ("empty", "NO_SIGNIFICANT_FINDINGS", 0, None),
        ("omitted_results", "NO_SIGNIFICANT_FINDINGS", 0, None),
        ("high", "HIGH_RISK", 1, None),
        ("medium", "REVIEW_REQUIRED", 1, None),
        ("failed_empty", "INCOMPLETE", 2, "ANALYSIS_FAILED"),
        ("failed_high", "HIGH_RISK", 1, "ANALYSIS_FAILED"),
        ("unknown_exit", "INCOMPLETE", 2, "EXECUTION_UNKNOWN"),
        ("invocation_failed", "INCOMPLETE", 2, "REPORTED_FAILURE"),
        ("missing", "INCOMPLETE", 2, "SARIF_MISSING"),
        ("invalid", "INCOMPLETE", 2, "INVALID_RESULT"),
        ("null_results", "INCOMPLETE", 2, "INVALID_RESULT"),
        ("timeout", "INCOMPLETE", 2, "TIMEOUT"),
        ("cancelled", "INCOMPLETE", 2, "CANCELLED"),
        ("stale", "INCOMPLETE", 2, "STALE_RESULT"),
        ("disabled", "NO_SIGNIFICANT_FINDINGS", 0, None),
        ("external_unknown", "INCOMPLETE", 2, "EXECUTION_UNKNOWN"),
        ("external_success", "NO_SIGNIFICANT_FINDINGS", 0, None),
        ("external_failed", "INCOMPLETE", 2, "REPORTED_FAILURE"),
    ],
)
def test_scan_decision(tmp_path, monkeypatch, case, expected, code, reason):
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.js").write_text("const count = 1;")
    pack = tmp_path / "qlpacks" / runner.PACK / runner.PACK_VERSION
    suite = pack / runner.SUITE
    suite.parent.mkdir(parents=True)
    suite.touch()
    (pack / "qlpack.yml").write_text(
        f"name: {runner.PACK}\nversion: {runner.PACK_VERSION}\n"
    )
    cli = tmp_path / "codeql"
    cli.touch(mode=0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    run = {"tool": {"driver": {"name": "CodeQL"}}, "results": []}
    if case in {"high", "medium", "failed_high"}:
        run["results"].append(
            {
                "ruleId": "js/xss",
                "level": "warning" if case == "medium" else "error",
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "a.js"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    if case in {
        "external_failed",
        "invocation_failed",
        "external_success",
        "failed_empty",
        "failed_high",
    }:
        run["invocations"] = [
            {
                "executionSuccessful": case
                not in {"external_failed", "invocation_failed"}
            }
        ]
    if case == "omitted_results":
        del run["results"]
    if case == "null_results":
        run["results"] = None
    payload = json.dumps({"version": "2.1.0", "runs": [run]})

    def command(args, root, timeout, output):
        assert case != "disabled" and not case.startswith("external")
        if args[1] == "version":
            output.write(b'{"version":"2.27.6"}')
        elif args[2] == "create":
            if case == "stale":
                (root / "results.sarif").write_text(payload)
        else:
            assert case != "stale"
            if case == "timeout":
                raise subprocess.TimeoutExpired(args, timeout)
            if case == "cancelled":
                raise KeyboardInterrupt()
            if case != "missing":
                (root / "results.sarif").write_text(
                    "{" if case == "invalid" else payload
                )
            if case == "unknown_exit":
                return None
            if case.startswith("failed_"):
                return 1
        return 0

    monkeypatch.setattr(runner, "command", command)
    args = ["--no-codeql" if case == "disabled" else "--codeql"]
    if case.startswith("external"):
        path = tmp_path / "external.sarif"
        path.write_text(payload)
        args = ["--codeql-sarif", str(path)]
    report_path = tmp_path / "report.json"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            str(project),
            "--offline",
            "--level",
            "quick",
            *args,
            "--output",
            str(report_path),
        ],
    )
    assert result.exit_code == code, (result.output, result.exception)
    report = json.loads(report_path.read_bytes())
    assert report["status"] == expected and expected in result.output
    checks = {c["name"]: c for c in report["checks"]}
    if case == "disabled":
        assert all("CodeQL" not in name for name in checks)
    else:
        c = checks["CodeQL SARIF import" if case.startswith("external") else "CodeQL"]
        assert c["failure_kind"] == reason
        if reason:
            assert c["status"] == "FAILED"
            assert (
                reason in result.output
                and report["assessment"]["audit_completeness"] == "INCOMPLETE"
            )
        else:
            assert c["status"] == ("FINDINGS" if code == 1 else "PASS")
    if case == "failed_high":
        assert [f["severity"] for f in report["findings"]] == ["HIGH"]
    if case == "external_unknown":
        assert report["metadata"]["codeql_sarif"]["status"] == "EMPTY"
        assert c["execution_status"] == "UNKNOWN"
