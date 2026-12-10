"""Integrity primitive for a caller-supplied release asset, never an executable loader."""

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import BinaryIO

from pydantic import BaseModel


def verify_sha256(stream: BinaryIO, expected: str) -> bool:
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("expected a SHA256 hex digest")
    digest = hashlib.sha256()
    while chunk := stream.read(1 << 20):
        digest.update(chunk)
    return hmac.compare_digest(digest.hexdigest(), expected.lower())


class Verification(BaseModel):
    checksum: str = "NOT_VERIFIED"
    signature: str = "NOT_VERIFIED"
    provenance: str = "NOT_VERIFIED"
    source_binary_equivalence: str = "NOT_VERIFIED"
    detail: str = ""


def copy_input(path: Path, dest: Path, limit: int) -> None:
    from .acquisition import excluded

    path = path.absolute()
    if path.resolve() != path or excluded(path.parts):
        raise ValueError("select a regular, non-sensitive local input")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    directory = os.open("/", flags)
    try:
        for part in path.parent.parts[1:]:
            fd = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = fd
        fd = os.open(
            path.name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=directory
        )
    finally:
        os.close(directory)
    with (
        os.fdopen(fd, "rb") as src,
        dest.open("xb") as out,
    ):
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("unsupported release input")
        count = 0
        while chunk := src.read(1 << 20):
            count += len(chunk)
            if count > limit:
                raise ValueError("release input too large")
            out.write(chunk)


async def verify_release(
    asset: Path,
    sha256: str,
    bundle: Path | None,
    root: Path | None,
    signer: str | None,
    issuer: str | None,
    repository: str | None,
    workflow: str | None,
    commit: str | None,
) -> Verification:
    """Verify supplied files in a private copy; only trusted verifier binaries are invoked."""
    from .scanners import capture

    result = Verification()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        artifact = folder / "artifact"
        copy_input(asset, artifact, 512 << 20)
        with artifact.open("rb") as f:
            ok = verify_sha256(f, sha256)
        result.checksum = "CHECKSUM_VERIFIED" if ok else "VERIFICATION_FAILED"
        if not ok or bundle is None:
            return result
        if (
            root is None
            or not signer
            or not issuer
            or not issuer.startswith("https://")
        ):
            raise ValueError(
                "bundle verification needs an independent trust root, expected issuer and signer"
            )
        proof = folder / "bundle.json"
        trust = folder / "trusted-root.json"
        copy_input(bundle, proof, 16 << 20)
        copy_input(root, trust, 4 << 20)
        if repository or workflow or commit:
            if not (
                repository
                and re.fullmatch(r"[\w-]+/[\w.-]+", repository)
                and workflow
                and re.fullmatch(r"\.github/workflows/[\w.-]+\.ya?ml", workflow)
                and commit
                and re.fullmatch(r"[0-9a-f]{40}", commit)
            ):
                raise ValueError(
                    "expected repository, workflow path and complete commit"
                )
            prog = shutil.which("gh", path="/opt/homebrew/bin:/usr/bin:/usr/local/bin")
            args = [
                "attestation",
                "verify",
                str(artifact),
                "--bundle",
                str(proof),
                "--custom-trusted-root",
                str(trust),
                "--repo",
                repository,
                "--source-digest",
                commit,
                "--cert-identity",
                signer,
                "--cert-oidc-issuer",
                issuer,
                "--predicate-type",
                "https://slsa.dev/provenance/v1",
                "--format",
                "json",
            ]
        else:
            prog = shutil.which(
                "cosign", path="/opt/homebrew/bin:/usr/bin:/usr/local/bin"
            )
            args = [
                "verify-blob",
                "--offline",
                "--bundle",
                str(proof),
                "--trusted-root",
                str(trust),
                "--certificate-identity",
                signer,
                "--certificate-oidc-issuer",
                issuer,
                str(artifact),
            ]
        if not prog:
            result.detail = "Verifier not installed"
            return result
        try:
            code, out = await capture([prog, *args], 60)
            if code:
                raise ValueError("verifier rejected artifact")
            if repository:
                verified = json.loads(out)
                valid = False
                for row in verified:
                    statement = row["verificationResult"]["statement"]
                    build = statement["predicate"]["buildDefinition"]
                    origin = build["externalParameters"]["workflow"]
                    expected_url = "https://github.com/" + repository
                    versions = build["resolvedDependencies"]
                    if (
                        statement["predicateType"] == "https://slsa.dev/provenance/v1"
                        and origin["repository"] == expected_url
                        and origin["path"] == workflow
                        and any(
                            d.get("uri", "").partition("@")[0] == "git+" + expected_url
                            and d.get("digest", {}).get("gitCommit") == commit
                            for d in versions
                        )
                        and any(
                            subject.get("digest", {}).get("sha256") == sha256.lower()
                            for subject in statement["subject"]
                        )
                    ):
                        valid = True
                        break
                if not valid:
                    raise ValueError("artifact provenance mismatch")
                result.provenance = "PROVENANCE_VERIFIED"
            result.signature = "SIGNATURE_VERIFIED"
        except (ValueError, OSError, TimeoutError, TypeError, KeyError, AttributeError):
            result.signature = "VERIFICATION_FAILED"
            if repository:
                result.provenance = "VERIFICATION_FAILED"
    return result
