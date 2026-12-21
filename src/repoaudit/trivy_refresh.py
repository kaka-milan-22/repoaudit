"""Explicit, target-free Trivy update. Scans only call local read-only helpers."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx

from .assessment import database_window
from .config import private_state
from .docker_host import docker_host

_LOCK: dict[str, str] = json.loads(
    files("repoaudit").joinpath("scanner-lock.json").read_bytes()
)["trivy"]
_REPO = "ghcr.io/aquasecurity/trivy-db"
_TAG = "2"
_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_LAYER = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
_HEX = re.compile("[0-9a-f]{64}")
_MAX_JSON = 65536
_MAX_DB = 4 << 30
_MAX_LAYER = 512 << 20
_ERRORS = (
    OSError,
    ValueError,
    RecursionError,
    httpx.HTTPError,
    subprocess.SubprocessError,
)


def _object(raw: bytes) -> dict[str, Any]:
    if len(raw) > _MAX_JSON:
        raise ValueError("oversize descriptor")
    try:
        obj = json.loads(raw)
    except RecursionError as exc:
        raise ValueError("nested descriptor") from exc
    if not isinstance(obj, dict) or not obj:
        raise ValueError("invalid descriptor")
    return obj


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _hex(value: object) -> str:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise ValueError("invalid SHA256")
    return value


def _layer(raw: bytes, digest: str) -> str:
    if _sha(raw) != _hex(digest):
        raise ValueError("manifest digest mismatch")
    obj = _object(raw)
    layers = obj.get("layers")
    if (
        obj.get("schemaVersion") != 2
        or obj.get("mediaType") != _MANIFEST
        or not isinstance(layers, list)
        or len(layers) != 1
        or not isinstance(layers[0], dict)
    ):
        raise ValueError("unexpected OCI manifest")
    layer = layers[0]
    if (
        layer.get("mediaType") != _LAYER
        or type(layer.get("size")) is not int
        or not 0 < layer["size"] <= _MAX_LAYER
        or not isinstance(layer.get("digest"), str)
        or not layer["digest"].startswith("sha256:")
        or "urls" in layer
    ):
        raise ValueError("unexpected Trivy database layer")
    return _hex(layer["digest"][7:])


def _get(client: httpx.Client, url: str, headers: dict[str, str]) -> tuple[bytes, str]:
    with client.stream(
        "GET", url, headers={**headers, "Accept-Encoding": "identity"}
    ) as response:
        response.raise_for_status()
        buf = bytearray()
        for chunk in response.iter_raw(8192):
            if len(buf) + len(chunk) > _MAX_JSON:
                raise ValueError("oversize registry reply")
            buf.extend(chunk)
        return bytes(buf), response.headers.get("Docker-Content-Digest", "")


def resolve() -> tuple[str, bytes]:
    """Resolve the official schema tag. Only the verified digest reaches Docker."""
    with httpx.Client(timeout=30, trust_env=False, follow_redirects=False) as client:
        auth, _ = _get(
            client,
            "https://ghcr.io/token?service=ghcr.io&scope=repository:aquasecurity/trivy-db:pull",
            {},
        )
        token = _object(auth).get("token")
        if not isinstance(token, str) or not token:
            raise ValueError("missing anonymous registry token")
        raw, digest = _get(
            client,
            f"https://ghcr.io/v2/aquasecurity/trivy-db/manifests/{_TAG}",
            {"Authorization": "Bearer " + token, "Accept": _MANIFEST},
        )
    if digest != "sha256:" + _sha(raw):
        raise ValueError("invalid registry digest")
    _layer(raw, digest[7:])
    return digest[7:], raw


def _directory(path: Path) -> Path:
    if path.resolve() != path or not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError("invalid database directory")
    return path


def _read(path: Path, *, database: bool = False) -> bytes:
    """Refuse symlinks, FIFOs, hard links and oversized files before reading."""
    if path.resolve() != path:
        raise ValueError("indirect database path")
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or not 0 < info.st_size <= (_MAX_DB if database else _MAX_JSON)
        ):
            raise ValueError("invalid database file")
        if database:
            return hashlib.file_digest(stream, "sha256").digest()
        return stream.read(_MAX_JSON + 1)


def _root() -> Path:
    return private_state().resolve() / "databases" / "trivy-v2"


def _read_state(root: Path) -> dict[str, str]:
    path = root / "current.json"
    if not os.path.lexists(path):
        if root.resolve() != root:
            raise ValueError("indirect database directory")
        return {}
    obj = _object(_read(path))
    result = {}
    if "active" in obj:
        result["active"] = _hex(obj["active"])
        result["receipt_sha256"] = _hex(obj.get("receipt_sha256"))
    if obj.get("status") not in ("REFRESHED", "CACHE_HIT", "FAILED"):
        raise ValueError("invalid refresh status")
    if obj["status"] != "FAILED" and "active" not in obj:
        raise ValueError("incomplete refresh")
    result["status"] = obj["status"]
    when = obj.get("attempted_at")
    if not isinstance(when, str) or datetime.fromisoformat(when).tzinfo is None:
        raise ValueError("invalid refresh time")
    result["attempted_at"] = when
    if "reason" in obj:
        if obj["reason"] not in (
            "RESOLUTION_FAILED",
            "DOWNLOAD_FAILED",
            "VALIDATION_FAILED",
            "PUBLICATION_FAILED",
        ):
            raise ValueError("invalid refresh failure")
        result["reason"] = obj["reason"]
    return result


def _publish(root: Path, state: dict[str, str]) -> None:
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps(state, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(tmp, root / "current.json")
        finally:
            tmp.unlink(missing_ok=True)


def _download(cache: Path, digest: str) -> None:
    """Use the same unprivileged downloader and limits as tools/prepare_scanners.py."""
    docker = shutil.which("docker")
    if not docker:
        raise ValueError("Docker unavailable")
    with tempfile.TemporaryDirectory() as config:
        cli = [docker, docker_host(), "--config", config]
        name = "repoaudit-trivy-" + secrets.token_hex(12)
        args = [
            *cli,
            "run",
            "--rm",
            "--name",
            name,
            "--pull=never",
            "--read-only",
            "--user=65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--cpus=1",
            "--memory=1g",
            "--pids-limit=64",
            "-e",
            "TMPDIR=/cache",
            "-v",
            f"{cache}:/cache",
            _LOCK["image"],
            "image",
            "--download-db-only",
            "--db-repository",
            f"{_REPO}@sha256:{_hex(digest)}",
            "--cache-dir",
            "/cache",
        ]
        # Only the disposable cache below a private 0700 parent is writable by the container.
        cache.chmod(0o777)
        try:
            subprocess.run(
                args,
                check=True,
                timeout=600,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd="/",
                env={"PATH": os.defpath, "HOME": "/nonexistent"},
            )
        except subprocess.TimeoutExpired:
            subprocess.run(
                [*cli, "rm", "-f", name], check=False, timeout=15, capture_output=True
            )
            raise
        finally:
            cache.chmod(0o700)


def _metadata(db: Path) -> tuple[dict[str, object], str]:
    _directory(db)
    raw = _read(db / "metadata.json")
    meta = _object(raw)
    return {
        "schema_version": meta.get("Version"),
        "updated_at": meta.get("UpdatedAt"),
        "next_update": meta.get("NextUpdate"),
        "downloaded_at": meta.get("DownloadedAt"),
    }, _sha(raw)


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid Trivy timestamp")
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError("missing Trivy timezone")
    return timestamp


def _receipt(folder: Path, digest: str) -> dict[str, object]:
    layer = _layer(_read(folder / "manifest.json"), digest)
    db = folder / "db"
    info, sha = _metadata(db)
    updated = _timestamp(info["updated_at"])
    if (
        info["schema_version"] != 2
        or updated >= _timestamp(info["next_update"])
        or not updated <= _timestamp(info["downloaded_at"]) <= datetime.now(UTC)
        or {entry.name for entry in db.iterdir()} != {"trivy.db", "metadata.json"}
    ):
        raise ValueError("invalid database schema or update window")
    return {
        **info,
        "artifact": f"{_REPO}@sha256:{digest}",
        "layer_sha256": layer,
        "metadata_sha256": sha,
        "db_sha256": _read(db / "trivy.db", database=True).hex(),
        "image": _LOCK["image"],
        "scanner_version": _LOCK["version"],
    }


def _verify(
    folder: Path, digest: str, expected: str | None
) -> tuple[dict[str, object], str]:
    _directory(folder)
    raw = _read(folder / "snapshot.json")
    if expected is not None and _sha(raw) != expected:
        raise ValueError("snapshot receipt changed")
    receipt = _receipt(folder, digest)
    if _object(raw) != receipt:
        raise ValueError("snapshot integrity check failed")
    return receipt, _sha(raw)


def refresh(expected: str | None = None) -> dict[str, object]:
    """Refresh in isolation, publishing only a complete, current snapshot."""
    root = _root()
    for path in (root.parent, root):
        path.mkdir(mode=0o700, exist_ok=True)
        _directory(path)
    with os.fdopen(
        os.open(
            root / ".lock",
            os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        ),
        "wb",
    ) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = _read_state(root)
        state = {"attempted_at": datetime.now(UTC).isoformat()}
        reason = "RESOLUTION_FAILED"
        try:
            digest, raw = resolve()
            layer = _layer(raw, digest)
            if expected is not None and digest != _hex(expected):
                raise ValueError("registry changed since resolution")
            folder = root / digest
            reason = "VALIDATION_FAILED"
            if os.path.lexists(folder):
                receipt, sha = _verify(
                    folder,
                    digest,
                    previous.get("receipt_sha256")
                    if previous.get("active") == digest
                    else None,
                )
                status = "CACHE_HIT"
            else:
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    cache = Path(tmp) / "cache"
                    cache.mkdir()
                    reason = "DOWNLOAD_FAILED"
                    _download(cache, digest)
                    reason = "VALIDATION_FAILED"
                    with (cache / "manifest.json").open("xb") as out:
                        out.write(raw)
                    receipt = _receipt(cache, digest)
                    if (
                        database_window(
                            receipt["updated_at"],
                            receipt["next_update"],
                            datetime.now(UTC),
                        )
                        != "WITHIN_UPDATE_WINDOW"
                    ):
                        raise ValueError("expired database")
                    data = json.dumps(receipt, sort_keys=True).encode()
                    with (cache / "snapshot.json").open("xb") as out:
                        out.write(data)
                    sha = _sha(data)
                    reason = "PUBLICATION_FAILED"
                    cache.rename(folder)
                    status = "REFRESHED"
            reason = "VALIDATION_FAILED"
            if (
                receipt["layer_sha256"] != layer
                or database_window(
                    receipt["updated_at"], receipt["next_update"], datetime.now(UTC)
                )
                != "WITHIN_UPDATE_WINDOW"
            ):
                raise ValueError("database outside update window")
            reason = "PUBLICATION_FAILED"
            state.update(active=digest, receipt_sha256=sha, status=status)
            _publish(root, state)
            return {**state, "database": receipt}
        except _ERRORS:
            failed = {
                **previous,
                "attempted_at": state["attempted_at"],
                "status": "FAILED",
                "reason": reason,
            }
            _publish(root, failed)
            return {**failed}


def selection() -> dict[str, str]:
    """Read the active pointer once. No registry access or automatic refresh."""
    return _read_state(_root())


def database_path(state: dict[str, str]) -> Path:
    root = _root()
    if "active" in state:
        return root / _hex(state["active"]) / "db"
    return root.parent / _LOCK["database"].split(":")[-1] / "db"


def snapshot(state: dict[str, str]) -> tuple[Path, dict[str, object]]:
    db = database_path(state)
    if "active" in state:
        receipt, _ = _verify(db.parent, state["active"], state["receipt_sha256"])
        return db, receipt
    info, sha = _metadata(db)
    if not info["updated_at"]:
        raise ValueError("missing legacy database metadata")
    if (
        not stat.S_ISREG((db / "trivy.db").lstat().st_mode)
        or (db / "trivy.db").is_symlink()
        or not (db / "trivy.db").stat().st_size
    ):
        raise ValueError("missing legacy database")
    return db, {**info, "artifact": _LOCK["database"], "metadata_sha256": sha}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--resolve",
        action="store_true",
        help="Verify the public manifest and print its SHA256.",
    )
    group.add_argument(
        "--refresh",
        action="store_true",
        help="Explicit online update from the official registry.",
    )
    group.add_argument(
        "--check", action="store_true", help="Offline snapshot and update-window check."
    )
    parser.add_argument(
        "--expected", help="Require this manifest SHA256 when refreshing."
    )
    args = parser.parse_args()
    if args.expected is not None and (
        not args.refresh or not _HEX.fullmatch(args.expected)
    ):
        parser.error("--expected requires --refresh and a lowercase SHA256")
    try:
        if args.resolve:
            print(resolve()[0])
            return 0
        if args.refresh:
            result = refresh(args.expected)
        else:
            state = selection()
            _, info = snapshot(state)
            window = database_window(
                info["updated_at"], info["next_update"], datetime.now(UTC)
            )
            result = {
                "status": "PASS",
                "refresh": state,
                "database": info,
                "freshness": window,
            }
            if state.get("status") == "FAILED":
                result.update(status="FAILED", reason="REFRESH_FAILED")
            elif window != "WITHIN_UPDATE_WINDOW":
                result.update(status="FAILED", reason=window)
        print(json.dumps(result))
        return int(result.get("status") == "FAILED")
    except _ERRORS as exc:
        reason = "STATE_UNAVAILABLE"
        if args.resolve:
            reason = "RESOLUTION_FAILED"
        elif args.check:
            reason = (
                "DATABASE_MISSING"
                if isinstance(exc, FileNotFoundError)
                else "DATABASE_INVALID"
            )
        print(json.dumps({"status": "FAILED", "reason": reason}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
