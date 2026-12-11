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
