"""Opt-in offline protocol test against already-prepared official images and databases."""

import asyncio
import os
from pathlib import Path

import pytest

from repoaudit.acquisition import local
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.scanners import official_config, scanners


@pytest.mark.skipif(
    not os.environ.get("REPOAUDIT_INTEGRATION_STATE"),
    reason="requires prepared official images and local DBs",
)
def test_real_scanners(monkeypatch):
    monkeypatch.setenv("REPOAUDIT_HOME", os.environ["REPOAUDIT_INTEGRATION_STATE"])
    s = local(Path(__file__).resolve().parents[1] / "fixtures/scanners")
    # Inert synthetic entropy sample assembled only inside the disposable projection.
    s.files["dummy.txt"] = (
        "github_token = " + "ghp_" + "0369CFILORUXadgjmpsvyBEHKNQTWZbehknq"
    )
    r = analyze(s, "standard")
    asyncio.run(scanners(s, r, official_config(Config(timeout=120)), True))
    checks = {c.name: c.status for c in r.checks}
    assert all(
        checks[n] in {"FINDINGS", "PASS"}
        for n in ("gitleaks", "syft", "semgrep", "trivy", "osv-scanner", "scorecard")
    ), checks
    assert any(f.id.startswith("gitleaks/") for f in r.findings)
    assert any(f.id.startswith("semgrep/") and f.evidence.line == 2 for f in r.findings)
    assert any(
        f.id.startswith("trivy/") and f.evidence.file == "requirements.txt"
        for f in r.findings
    )
    assert "requests@2.32.3" in r.changes["dependencies"]
