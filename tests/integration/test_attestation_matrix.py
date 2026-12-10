"""Opt-in offline policy matrix over the public, signed GitHub CLI demo wheel."""

import asyncio
import hashlib
import json
import os
from pathlib import Path

import pytest

from repoaudit.integrity import verify_release


@pytest.mark.skipif(
    not os.getenv("REPOAUDIT_ATTESTATION_FIXTURES"),
    reason="requires independently prepared gh demo artifact, bundle and trust roots",
)
@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "digest",
        "signer",
        "issuer",
        "repo",
        "commit",
        "workflow",
        "tampered",
        "missing",
        "unavailable",
    ],
)
def test_attestation(case, tmp_path, monkeypatch):
    root = Path(os.environ["REPOAUDIT_ATTESTATION_FIXTURES"]).resolve()
    asset = root / "github_provenance_demo-0.0.12-py3-none-any.whl"
    bundle = root / "github_provenance_demo-0.0.12-py3-none-any-bundle.jsonl"
    digest = "ae57936def59bc4c75edd3a837d89bcefc6d3a5e31d55a6fa7a71624f92c3c3b"
    assert hashlib.sha256(asset.read_bytes()).hexdigest() == digest
    signer = "https://github.com/actions/attest-demo/.github/workflows/build-python.yml@refs/heads/main"
    if case == "tampered":
        data = json.loads(bundle.read_text())
        data["dsseEnvelope"]["payload"] = "e30="
        bundle = tmp_path.resolve() / "changed.json"
        bundle.write_text(json.dumps(data))
    if case == "unavailable":
        monkeypatch.setattr("repoaudit.integrity.shutil.which", lambda *a, **kw: None)
    v = asyncio.run(
        verify_release(
            asset,
            "0" * 64 if case == "digest" else digest,
            None if case == "missing" else bundle,
            root / "roots.jsonl",
            signer + "x" if case == "signer" else signer,
            "https://example.invalid"
            if case == "issuer"
            else "https://token.actions.githubusercontent.com",
            "example/demo" if case == "repo" else "actions/attest-demo",
            ".github/workflows/other.yml"
            if case == "workflow"
            else ".github/workflows/build-python.yml",
            "0" * 40
            if case == "commit"
            else "a6c23b9806c593664f68637c8f9d45dfcf98b2db",
        )
    )
    assert v.source_binary_equivalence == "NOT_VERIFIED"
    assert v.checksum == (
        "VERIFICATION_FAILED" if case == "digest" else "CHECKSUM_VERIFIED"
    )
    if case == "valid":
        assert (v.signature, v.provenance) == (
            "SIGNATURE_VERIFIED",
            "PROVENANCE_VERIFIED",
        )
    elif case in {"digest", "missing", "unavailable"}:
        assert v.provenance == "NOT_VERIFIED"
    else:
        assert v.provenance == "VERIFICATION_FAILED"
