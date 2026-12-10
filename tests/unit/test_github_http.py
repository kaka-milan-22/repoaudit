import errno
import io
import json
import socket
import ssl
import time
import zipfile
from importlib.metadata import version

import httpx
import pytest
from typer.testing import CliRunner

from repoaudit import acquisition
from repoaudit.cli import app
from repoaudit.github_http import AcquisitionError, bounded

API = "https://api.github.com/repos/acme/example/commits/HEAD"
TARGET = "https://github.com/acme/example"
SHA = "7" * 40


@pytest.fixture
def wire(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr("repoaudit.github_http.time.sleep", lambda _: None)
    original = httpx.Client

    def install(handler):
        client = original(transport=httpx.MockTransport(handler), trust_env=False)
        monkeypatch.setattr(acquisition.httpx, "Client", lambda **_: client)
        return client

    return install


@pytest.mark.parametrize(
    "status,headers,reason,count",
    [
        (401, {}, "HTTP_UNAUTHORIZED", 1),
        (403, {}, "HTTP_FORBIDDEN", 1),
        (403, {"X-RateLimit-Remaining": "0"}, "RATE_LIMITED", 3),
        (404, {}, "REF_NOT_FOUND", 1),
        (429, {}, "RATE_LIMITED", 3),
        (429, {"Retry-After": "60"}, "RATE_LIMITED", 1),
        (502, {}, "SERVICE_UNAVAILABLE", 3),
        (503, {}, "SERVICE_UNAVAILABLE", 3),
        (504, {}, "SERVICE_UNAVAILABLE", 3),
        (302, {"Location": "http://127.0.0.1/?secret=hidden"}, "REDIRECT_REJECTED", 1),
        (301, {"Location": API}, "REDIRECT_REJECTED", 1),
    ],
)
def test_http_failures(wire, status, headers, reason, count):
    requests = []

    def serve(r):
        requests.append(r)
        return httpx.Response(
            status,
            headers=headers | {"X-GitHub-Request-Id": "\x1b[31mBAD"},
            text="private-body",
        )

    wire(serve)
    with pytest.raises(AcquisitionError) as caught:
        acquisition.acquire(TARGET, None, False)
    err = caught.value.record()
    assert (len(requests), err["stage"], err["reason"], err["status"]) == (
        count,
        "RESOLVE_REVISION",
        reason,
        status,
    )
    assert all(s not in str(err) for s in ("private-body", "hidden", "BAD"))


def archive():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.writestr(f"example-{SHA}/readme", "public text")
    return stream.getvalue()


@pytest.mark.parametrize(
    "mode", ["ok", "bad_zip", "download_failed", "private", "bad_metadata"]
)
def test_acquire_chain(wire, monkeypatch, mode):
    monkeypatch.setenv("GITHUB_TOKEN", "unit-test-token")
    monkeypatch.setenv("HTTPS_PROXY", "http://login:private-pass@localhost:9")
    seen = []

    def serve(r):
        seen.append(r)
        if r.url.host == "codeload.github.com":
            assert r.url.path.endswith(SHA) and "authorization" not in r.headers
            return httpx.Response(
                502 if mode == "download_failed" else 200,
                content=b"invalid" if mode == "bad_zip" else archive(),
            )
        assert r.headers["authorization"] == "Bearer unit-test-token"
        if len(seen) == 1:
            return httpx.Response(200, json={"private": mode == "private"})
        if r.url.path.endswith("/commits/HEAD"):
            return httpx.Response(200, text=SHA)
        if mode == "bad_metadata":
            return httpx.Response(503)
        return httpx.Response(
            200, json=[] if r.url.path.endswith(("/commits", "/releases")) else {}
        )

    wire(serve)
    if mode in {"download_failed", "bad_zip", "private"}:
        with pytest.raises(AcquisitionError) as caught:
            acquisition.acquire(TARGET, None, False)
        assert (
            caught.value.stage
            == {
                "download_failed": "DOWNLOAD_ARCHIVE",
                "bad_zip": "VALIDATE_ARCHIVE",
                "private": "RESOLVE_REVISION",
            }[mode]
        )
        assert "unit-test-token" not in str(caught.value.record())
        if mode == "private":
            assert len(seen) == 1
    else:
        snap = acquisition.acquire(TARGET, None, False)
        assert snap.commit == SHA and snap.files == {"readme": "public text"}
        assert ("http_failures" in snap.metadata) == (mode == "bad_metadata")
        assert all(
            s not in json.dumps(snap.metadata)
            for s in ("unit-test-token", "private-pass")
        )


@pytest.mark.parametrize(
    "cause,exception,reason,attempts",
    [
        (None, httpx.ConnectTimeout, "CONNECTION_TIMEOUT", 3),
        (None, httpx.ReadTimeout, "READ_TIMEOUT", 1),
        (
            ConnectionResetError(errno.ECONNRESET, "reset"),
            httpx.ReadError,
            "CONNECTION_FAILED",
            3,
        ),
        (socket.gaierror(), httpx.ConnectError, "DNS_RESOLUTION_FAILED", 1),
        (
            ssl.SSLCertVerificationError(),
            httpx.ConnectError,
            "TLS_VERIFICATION_FAILED",
            1,
        ),
    ],
)
def test_transport(wire, cause, exception, reason, attempts):
    seen = []

    def serve(r):
        seen.append(r)
        raise exception("private proxy credential") from cause

    wire(serve)
    with pytest.raises(AcquisitionError) as caught:
        acquisition.acquire(TARGET, None, False)
    assert caught.value.reason == reason and len(seen) == attempts
    assert "private" not in str(caught.value.record())


def test_deadline_offline_and_size(wire):
    seen = []

    def serve(r):
        seen.append(r)
        return httpx.Response(200, content=b"x" * 10)

    client = wire(serve)
    with pytest.raises(ValueError):
        acquisition.acquire(TARGET, None, True)
    with pytest.raises(AcquisitionError, match="ACQUISITION_DEADLINE"):
        bounded(client, API, 20, time.monotonic() - 1, stage="RESOLVE_REVISION")
    assert not seen
    with pytest.raises(AcquisitionError, match="DOWNLOAD_LIMIT_EXCEEDED"):
        bounded(client, API, 5, time.monotonic() + 5, stage="RESOLVE_REVISION")


def test_retry_recovers(wire):
    calls = []

    def serve(r):
        calls.append(r)
        return httpx.Response(503 if len(calls) == 1 else 200, content=b"ok")

    client = wire(serve)
    assert (
        bounded(client, API, 10, time.monotonic() + 3, stage="RESOLVE_REVISION")
        == b"ok"
    )
    assert len(calls) == 2


def test_version_doctor_preflight(tmp_path, monkeypatch):
    runner = CliRunner()
    installed = version("repoaudit")
    assert runner.invoke(app, ["--version"]).stdout.strip() == f"RepoAudit {installed}"
    assert (
        runner.invoke(app, ["doctor"]).stdout.splitlines()[0]
        == f"RepoAudit: {installed}"
    )
    output = tmp_path / "exists.html"
    output.write_text("original")
    monkeypatch.setattr(
        acquisition.httpx, "Client", lambda **_: pytest.fail("unexpected HTTP")
    )
    result = runner.invoke(app, ["scan", TARGET, "--output", str(output)])
    assert result.exit_code == 2 and "Output file already exists" in result.output
    assert output.read_text() == "original"


def test_interrupted_download_shares_size_limit(wire):
    class Interrupted(httpx.SyncByteStream):
        def __iter__(self):
            yield b"1234"
            try:
                raise ConnectionResetError(errno.ECONNRESET, "reset")
            except ConnectionResetError as exc:
                raise httpx.ReadError("interrupted") from exc

    calls = []

    def serve(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, stream=Interrupted())
        return httpx.Response(200, content=b"12345")

    client = wire(serve)
    with pytest.raises(AcquisitionError, match="DOWNLOAD_LIMIT_EXCEEDED"):
        bounded(client, API, 8, time.monotonic() + 10, stage="DOWNLOAD_ARCHIVE")
    assert len(calls) == 2


def test_backoff_cannot_start_request_after_deadline(wire):
    calls = []

    def serve(r):
        calls.append(r)
        return httpx.Response(503, headers={"Retry-After": "4"})

    client = wire(serve)
    with pytest.raises(AcquisitionError) as err:
        bounded(client, API, 100, time.monotonic() + 2, stage="DOWNLOAD_ARCHIVE")
    assert len(calls) == 1 and err.value.details["retry_after_seconds"] == 4


def test_cli_reports_archive_endpoint(wire):
    def serve(request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, text=SHA)
        return httpx.Response(
            503, text="untrusted response", headers={"Retry-After": "60"}
        )

    wire(serve)
    result = CliRunner().invoke(app, ["scan", TARGET, "--progress", "--no-ai"])
    assert result.exit_code == 2 and "untrusted response" not in result.output
    diagnostic = json.loads(result.output.split("Acquisition failed\n")[1])
    assert (diagnostic["stage"], diagnostic["host"], diagnostic["status"]) == (
        "DOWNLOAD_ARCHIVE",
        "codeload.github.com",
        503,
    )
