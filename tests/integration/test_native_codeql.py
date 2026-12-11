"""Run the installed CodeQL bundle against pinned inert upstream source."""

import hashlib
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from repoaudit.cli import app


@pytest.mark.skipif(
    not os.getenv("REPOAUDIT_CODEQL_FIXTURES"),
    reason="requires native bundle and pinned upstream input",
)
def test_native_extraction_and_sarif(tmp_path):
    source = (Path(os.environ["REPOAUDIT_CODEQL_FIXTURES"]) / "tst.js").read_bytes()
    assert (
        hashlib.sha1(f"blob {len(source)}\0".encode() + source).hexdigest()
        == "9916c811b7936b074250cf5f56eb8f8bf89add97"
    )
    target = (tmp_path / "sample").resolve()
    target.mkdir()
    (target / "tst.js").write_bytes(source)
    run = CliRunner().invoke(
        app,
        [
            "scan",
            str(target),
            "--offline",
            "--no-ai",
            "--codeql",
            "--level",
            "deep",
            "--format",
            "json",
        ],
    )
    assert run.exit_code == 1, run.output
    data = json.loads(run.output)
    assert data["metadata"]["codeql_execution"]["stage_exit_codes"] == {
        "version": 0,
        "database_create": 0,
        "database_analyze": 0,
    }
    receipt = data["metadata"]["codeql_sarif"]
    assert (
        receipt["status"] == "IMPORTED"
        and receipt["records"] == receipt["imported"] == 4
    )
    assert {
        f["evidence"]["line"]
        for f in data["findings"]
        if f["id"] == "CodeQL/js/weak-cryptographic-algorithm"
    } == {11, 17, 22}
