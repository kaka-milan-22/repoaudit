import asyncio
import hashlib

from repoaudit.integrity import verify_release


def test_checksum_has_no_signer_authority(tmp_path):
    artifact = tmp_path.resolve() / "artifact"
    artifact.write_bytes(b"fixture")
    result = asyncio.run(
        verify_release(
            artifact,
            hashlib.sha256(b"fixture").hexdigest(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    )
    assert result.checksum == "CHECKSUM_VERIFIED"
    assert (
        result.signature
        == result.provenance
        == result.source_binary_equivalence
        == "NOT_VERIFIED"
    )


def test_invalid_bundle_with_real_gh(tmp_path):
    import shutil

    import pytest

    if not shutil.which("gh"):
        pytest.skip("gh unavailable")
    root = tmp_path.resolve()
    for name in ("artifact", "bundle.json", "root.json"):
        (root / name).write_bytes(b"{}")
    result = asyncio.run(
        verify_release(
            root / "artifact",
            hashlib.sha256(b"{}").hexdigest(),
            root / "bundle.json",
            root / "root.json",
            "https://example.invalid/signer",
            "https://example.invalid/issuer",
            "example/repo",
            ".github/workflows/build.yml",
            "a" * 40,
        )
    )
    assert result.provenance == "VERIFICATION_FAILED"
