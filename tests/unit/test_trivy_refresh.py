"""No external access or target execution. Real database tests are documented separately."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import pytest
import yaml

from repoaudit import scanners
from repoaudit import trivy_refresh as updater
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.coverage import finalize
from repoaudit.evidence_index import index_report


def _manifest(marker: str = "one") -> tuple[str, bytes]:
    raw = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
                    "size": 1024,
                    "digest": "sha256:" + hashlib.sha256(marker.encode()).hexdigest(),
                }
            ],
        }
    ).encode()
    return hashlib.sha256(raw).hexdigest(), raw


def _data(cache: Path, **override: Any) -> Path:
    db = cache / "db"
    db.mkdir(parents=True)
    now = datetime.now(UTC)
    meta = {
        "Version": 2,
        "UpdatedAt": (now - timedelta(hours=2)).isoformat(),
        "NextUpdate": (now + timedelta(hours=2)).isoformat(),
        "DownloadedAt": (now - timedelta(minutes=1)).isoformat(),
        **override,
    }
    (db / "trivy.db").write_bytes(b"unit test fixture")
    (db / "metadata.json").write_text(json.dumps(meta))
    return db


@pytest.fixture
def downloads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    def download(path: Path, digest: str) -> None:
        seen.append(digest)
        _data(path)

    monkeypatch.setattr(updater, "resolve", _manifest)
    monkeypatch.setattr(updater, "_download", download)
    return seen


def _check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], code: int
) -> dict[str, Any]:
    monkeypatch.setattr(sys, "argv", ["trivy_refresh", "--check"])
    assert updater.main() == code
    result: dict[str, Any] = json.loads(capsys.readouterr().out)
    return result


def test_fresh_cache_rehash_offline(
    downloads: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    digest = _manifest()[0]
    result = updater.refresh(digest)
    assert result["status"] == "REFRESHED"
    first = updater.selection()
    path, metadata = updater.snapshot(first)
    assert metadata["artifact"] == "ghcr.io/aquasecurity/trivy-db@sha256:" + digest
    assert (
        metadata["db_sha256"]
        == hashlib.sha256((path / "trivy.db").read_bytes()).hexdigest()
    )
    assert updater.refresh(digest)["status"] == "CACHE_HIT"
    assert downloads == [digest]
    assert updater.selection()["receipt_sha256"] == first["receipt_sha256"]
    monkeypatch.setattr(
        updater, "resolve", lambda: pytest.fail("offline check called registry")
    )
    assert _check(monkeypatch, capsys, 0)["freshness"] == "WITHIN_UPDATE_WINDOW"
    assert updater.snapshot(first) == (path, metadata)


def test_new_digest_keeps_previous_and_legacy(
    downloads: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    old = updater.database_path({})
    _data(old.parent, NextUpdate=(datetime.now(UTC) - timedelta(hours=1)).isoformat())
    original = updater.snapshot({})
    updater.refresh()
    state = updater.selection()
    path, info = updater.snapshot(state)
    monkeypatch.setattr(updater, "resolve", lambda: _manifest("two"))
    assert updater.refresh()["status"] == "REFRESHED"
    assert updater.snapshot(state) == (path, info)
    assert updater.snapshot({}) == original
    assert updater.snapshot(updater.selection())[0] != path
    assert len(downloads) == 2


def test_ci_restores_content_only_and_verifies_again(
    downloads: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    updater.refresh()
    old = updater.selection()
    folder = updater.database_path(old).parent
    monkeypatch.setenv("REPOAUDIT_HOME", str(tmp_path / "new-runner"))
    shutil.copytree(folder, updater._root() / folder.name)
    assert updater.selection() == {}
    assert updater.refresh(old["active"])["status"] == "CACHE_HIT"
    assert len(downloads) == 1
    assert updater.selection()["receipt_sha256"] == old["receipt_sha256"]


def test_cached_snapshot_can_expire_without_changing_data(
    downloads: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    updater.refresh()
    old = updater.selection()
    database, metadata = updater.snapshot(old)
    due = datetime.fromisoformat(str(metadata["next_update"]))

    class Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Self:
            return cls.fromisoformat(due.isoformat())

    monkeypatch.setattr(updater, "datetime", Clock)
    assert _check(monkeypatch, capsys, 1)["reason"] == "UPDATE_OVERDUE"
    assert updater.refresh()["status"] == "FAILED"
    assert updater.snapshot(updater.selection()) == (database, metadata)
    assert len(downloads) == 1


def test_symlinked_database_directory_refused(
    downloads: list[str], tmp_path: Path
) -> None:
    outside = tmp_path / "unrelated"
    outside.mkdir()
    updater._root().parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        updater.refresh()
    assert not list(outside.iterdir()) and not downloads


def test_failed_update_does_not_advance_pointer(
    downloads: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    updater.refresh()
    previous = updater.selection()
    monkeypatch.setattr(updater, "resolve", lambda: _manifest("next"))

    def interrupted(root: Path, state: dict[str, str]) -> None:
        raise OSError("publication unavailable")

    monkeypatch.setattr(updater, "_publish", interrupted)
    with pytest.raises(OSError):
        updater.refresh()
    assert updater.selection() == previous


def test_failed_resolution_preserves_active(
    downloads: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    updater.refresh()
    first = updater.snapshot(updater.selection())
    failed = updater.refresh(_manifest("other")[0])
    assert failed["status"] == "FAILED" and failed["reason"] == "RESOLUTION_FAILED"
    assert updater.snapshot(updater.selection()) == first
    assert len(downloads) == 1
    result = _check(monkeypatch, capsys, 1)
    assert (
        result["reason"] == "REFRESH_FAILED"
        and result["freshness"] == "WITHIN_UPDATE_WINDOW"
    )
    assert updater.refresh()["status"] == "CACHE_HIT"
    assert "reason" not in updater.selection()


def test_exception_does_not_leak_or_install(
    downloads: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failed(path: Path, digest: str) -> None:
        _data(path)
        raise subprocess.CalledProcessError(1, "private diagnostics")

    monkeypatch.setattr(updater, "_download", failed)
    result = updater.refresh()
    assert result["reason"] == "DOWNLOAD_FAILED"
    assert "private diagnostics" not in json.dumps(result)
    assert "active" not in updater.selection()
    assert not (updater._root() / _manifest()[0]).exists()


@pytest.mark.parametrize(
    "issue",
    [
        "expired",
        "future",
        "invalid",
        "naive",
        "schema",
        "missing",
        "empty",
        "indirect",
        "extra",
    ],
)
def test_failed_refresh_never_replaces_valid_cache(
    downloads: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, issue: str
) -> None:
    updater.refresh()
    state = updater.selection()
    original = updater.snapshot(state)

    def invalid(path: Path, digest: str) -> None:
        now = datetime.now(UTC)
        fields: dict[str, dict[str, object]] = {
            "expired": {"NextUpdate": (now - timedelta(minutes=10)).isoformat()},
            "future": {"UpdatedAt": (now + timedelta(hours=1)).isoformat()},
            "invalid": {"NextUpdate": "unknown"},
            "naive": {"UpdatedAt": "2026-01-01T00:00:00"},
            "schema": {"Version": 1},
        }
        db = _data(path, **fields.get(issue, {}))
        if issue == "missing":
            (db / "metadata.json").unlink()
        elif issue == "empty":
            (db / "trivy.db").write_bytes(b"")
        elif issue == "indirect":
            f = tmp_path / "other"
            (db / "trivy.db").rename(f)
            (db / "trivy.db").symlink_to(f)
        elif issue == "extra":
            (db / "extra.txt").write_text("extra")

    monkeypatch.setattr(updater, "resolve", lambda: _manifest("other"))
    monkeypatch.setattr(updater, "_download", invalid)
    result = updater.refresh()
    assert result["reason"] == "VALIDATION_FAILED"
    assert updater.snapshot(updater.selection()) == original
    assert updater.selection()["active"] == state["active"]
    assert not (updater._root() / _manifest("other")[0]).exists()


@pytest.mark.parametrize(
    "name", ["db/metadata.json", "db/trivy.db", "manifest.json", "snapshot.json"]
)
def test_cache_tamper_fails_closed(downloads: list[str], name: str) -> None:
    updater.refresh()
    state = updater.selection()
    file = updater.database_path(state).parent / name
    file.write_bytes(file.read_bytes() + b" ")
    with pytest.raises(ValueError):
        updater.snapshot(state)
    assert updater.refresh()["status"] == "FAILED"
    assert len(downloads) == 1


def test_bad_pointer_no_silent_fallback(downloads: list[str]) -> None:
    legacy = updater.database_path({})
    _data(legacy.parent)
    updater.refresh()
    state = updater.selection()
    state["active"] = "../outside"
    (updater._root() / "current.json").write_text(json.dumps(state))
    with pytest.raises(ValueError):
        updater.selection()


def test_missing_and_legacy_overdue(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _check(monkeypatch, capsys, 1)["reason"] == "DATABASE_MISSING"
    legacy = updater.database_path({})
    _data(
        legacy.parent,
        NextUpdate=(datetime.now(UTC) - timedelta(minutes=30)).isoformat(),
    )
    result = _check(monkeypatch, capsys, 1)
    assert result["reason"] == "UPDATE_OVERDUE"
    assert result["database"]["artifact"] == updater._LOCK["database"]


@pytest.mark.parametrize("issue", ["digest", "type", "size", "count", "url", "schema"])
def test_reject_unexpected_oci_layer(issue: str) -> None:
    _, raw = _manifest()
    obj = json.loads(raw)
    layer = obj["layers"][0]
    if issue == "digest":
        layer["digest"] = "sha256:short"
    elif issue == "type":
        layer["mediaType"] = "text/plain"
    elif issue == "size":
        layer["size"] = updater._MAX_LAYER + 1
    elif issue == "count":
        obj["layers"].append(layer)
    elif issue == "url":
        layer["urls"] = ["https://untrusted.invalid/"]
    else:
        obj["schemaVersion"] = 1
    raw = json.dumps(obj).encode()
    with pytest.raises(ValueError):
        updater._layer(raw, hashlib.sha256(raw).hexdigest())


def test_mismatched_registry_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    digest, raw = _manifest()

    def fake(client: object, url: str, headers: dict[str, str]) -> tuple[bytes, str]:
        if url.startswith("https://ghcr.io/token?"):
            return b'{"token":"anonymous"}', ""
        assert url == "https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2"
        return raw + b" ", "sha256:" + digest

    monkeypatch.setattr(updater, "_get", fake)
    with pytest.raises(ValueError, match="registry digest"):
        updater.resolve()


def test_pinned_downloader_empty_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    digest, _ = _manifest()
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(
        updater, "docker_host", lambda: "--host=unix:///tmp/fixture.sock"
    )
    captured: list[list[str]] = []

    def run(args: list[str], **kwargs: Any) -> None:
        captured.append(args)
        config = Path(args[args.index("--config") + 1])
        assert config.is_dir() and not list(config.iterdir())
        assert kwargs["env"] == {"PATH": os.defpath, "HOME": "/nonexistent"}
        assert kwargs["check"] and kwargs["timeout"] == 600

    monkeypatch.setattr(subprocess, "run", run)
    cache = tmp_path / "staging"
    cache.mkdir()
    updater._download(cache, digest)
    assert cache.stat().st_mode & 0o777 == 0o700
    (args,) = captured
    assert {
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--pull=never",
        "--security-opt=no-new-privileges",
        "--download-db-only",
        updater._LOCK["image"],
        "ghcr.io/aquasecurity/trivy-db@sha256:" + digest,
    } <= set(args)
    assert (
        args.count("-v") == 1 and args[args.index("-v") + 1] == str(cache) + ":/cache"
    )


def test_ci_trivy_main_only_and_pinned() -> None:
    workflow = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["verify"]["steps"]
    subset = [s for s in steps if "Trivy" in s.get("name", "")]
    assert len(subset) == 3
    assert all(
        "github.event_name == 'push'" in s["if"] and "refs/heads/main" in s["if"]
        for s in subset
    )
    cache = subset[1]
    assert (
        cache["uses"].startswith("actions/cache@")
        and len(cache["uses"].split("@")[1]) == 40
    )
    assert "restore-keys" not in cache["with"]
    assert "steps.trivy.outputs.digest" in cache["with"]["key"]
    assert (
        "--refresh --expected" in subset[-1]["run"] and "--check" in subset[-1]["run"]
    )


@pytest.mark.parametrize(
    ("case", "expected", "window", "doctor_status"),
    [
        ("current", "NO_FINDINGS", "WITHIN_UPDATE_WINDOW", "AVAILABLE"),
        ("stale", "DATABASE_STALE", "UPDATE_OVERDUE", "AVAILABLE"),
        ("missing", "SCAN_FAILED", "UNKNOWN", "DATABASE_MISSING"),
        ("failed", "PARTIAL_ANALYSIS", "WITHIN_UPDATE_WINDOW", "AVAILABLE"),
        ("bad_hash", "SCAN_FAILED", "UNKNOWN", "EXECUTION_FAILED"),
        ("missing_failed", "SCAN_FAILED", "UNKNOWN", "DATABASE_MISSING"),
    ],
)
def test_offline_adapter_receipts(
    case: str,
    expected: str,
    window: str,
    doctor_status: str,
    downloads: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if case == "stale":
        _data(
            updater.database_path({}).parent,
            NextUpdate=(datetime.now(UTC) - timedelta(minutes=10)).isoformat(),
        )
    if case in {"current", "bad_hash", "failed"}:
        updater.refresh()
    if case in {"failed", "missing_failed"}:
        updater.refresh(_manifest("mismatch")[0])
    if case == "bad_hash":
        (scanners.trivy_db() / "trivy.db").write_bytes(b"modified")
    monkeypatch.setattr(
        updater, "resolve", lambda: pytest.fail("offline operation requested a refresh")
    )
    monkeypatch.setattr(scanners, "external_tool", lambda *args: "/usr/bin/docker")
    commands: list[list[str]] = []

    async def capture(args: list[str], timeout: int) -> tuple[int, bytes]:
        if "run" in args:
            commands.append(args)
            return 0, b'{"SchemaVersion":2,"Results":[{"Target":"requirements.txt"}]}'
        if "inspect" in args:
            return 0, b"linux sha256:" + b"0" * 64
        return 0, b""

    monkeypatch.setattr(scanners, "capture", capture)
    c = Config(scanner_images={"trivy": scanners.CATALOG["trivy"]["image"]})
    ready = expected != "SCAN_FAILED"
    assert scanners.database_ready("trivy") == ready
    doctor, detail = asyncio.run(scanners.preflight(c, "trivy", "docker"))
    assert doctor == doctor_status
    s = Snapshot(repository="synthetic/input", kind="synthetic")
    s.tick()
    s.add("requirements.txt", b"sample==1.0\n")
    report = analyze(s, "standard")
    asyncio.run(scanners.scanners(s, report, c, True))
    finalize(report)
    index_report(report, [])
    data = report.model_dump()
    receipt = data["metadata"]["scanner_coverage"]["trivy"]
    assert receipt["analysis_status"] == expected
    assert receipt["raw_outcome"] == ("PASS" if ready else "FAILED")
    assert data["metadata"]["database_freshness"]["trivy"]["status"] == window
    gaps = {
        r["outcome"]
        for r in data["metadata"]["coverage_gaps"]
        if r.get("scanner") == "trivy"
    }
    if case in {"failed", "missing_failed"}:
        assert "DATABASE_REFRESH_FAILED" in gaps
        assert data["metadata"]["trivy_refresh"]["status"] == "FAILED"
        if ready:
            assert "DATABASE_REFRESH_FAILED" in detail
    if case == "stale":
        assert "DATABASE_UPDATE_OVERDUE" in gaps and "DATABASE_UPDATE_OVERDUE" in detail
        assert data["assessment"]["audit_completeness"] == "INCOMPLETE"
        assert data["scan_outcome"] == "INCOMPLETE"
    if not ready:
        assert not commands
        assert "trivy_database" not in data["metadata"]
        assert (
            next(ch for ch in report.checks if ch.name == "trivy").failure_reason
            == "DATABASE_UNAVAILABLE"
        )
        return
    (command,) = commands
    assert {
        "--pull=never",
        "--network=none",
        "--read-only",
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        str(scanners.trivy_db()) + ":/cache/db:ro",
    } <= set(command)
    artifact = data["metadata"]["trivy_database"]["artifact"]
    if case == "stale":
        assert artifact == scanners.CATALOG["trivy"]["database"]
    else:
        assert artifact == "ghcr.io/aquasecurity/trivy-db@sha256:" + downloads[0]
