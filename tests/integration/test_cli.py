import json
from pathlib import Path

from typer.testing import CliRunner

from repoaudit.cli import app

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def test_cli_lifecycle(tmp_path):
    runner = CliRunner()

    def run(*args):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        return result.output

    run("config", "init")
    run("doctor")
    out = tmp_path / "report"
    run("scan", str(FIX / "suspicious"), "--no-ai", "--output", str(out))
    report = json.loads((out / "report.json").read_text())
    assert report["status"] == "HIGH_RISK"
    assert {f["data_type"] for f in report["flows"] if f["status"] == "verified"} == {
        "Credential file",
        "Environment variable",
    }
    assert {f["id"] for f in report["findings"]} >= {
        "RA-OBF",
        "RA-TLS",
        "RA-INSTALL",
        "RA-LIFECYCLE",
        "RA-PERSIST",
        "RA-TELEM",
    }
    assert "HIGH_RISK" in run("history")
    assert not json.loads(
        run("diff", str(out / "report.json"), str(out / "report.json"))
    )["findings"]["added"]
    benign = json.loads(
        run("scan", str(FIX / "benign"), "--offline", "--format", "json")
    )
    assert benign["status"] == "INCOMPLETE"
    assert not any(f["verified"] for f in benign["findings"])
    assert all(f["severity"] == "INFO" for f in benign["findings"])
    assert any(
        c["name"] == "dependency vulnerability database" for c in benign["checks"]
    )


def test_offline_rejects_remote():
    assert (
        CliRunner()
        .invoke(app, ["scan", "https://github.com/example/fixture", "--offline"])
        .exit_code
        == 2
    )
