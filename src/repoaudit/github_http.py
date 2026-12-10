"""Bounded GET requests to RepoAudit's fixed public GitHub endpoints."""

import errno
import random
import re
import socket
import ssl
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx


class AcquisitionError(ValueError):
    def __init__(
        self, stage: str, reason: str, *, retryable: bool = False, **details: object
    ):
        self.stage = stage
        self.reason = reason
        self.retryable = retryable
        self.details = details
        super().__init__(f"{stage}: {reason}")

    def record(self) -> dict[str, object]:
        return dict(
            stage=self.stage,
            reason=self.reason,
            retryable=self.retryable,
            **self.details,
        )


def _causes(exc: BaseException) -> Iterator[BaseException]:
    current: BaseException | None = exc
    while current:
        yield current
        current = current.__cause__ or current.__context__


def _transport(exc: httpx.TransportError) -> tuple[str, bool]:
    for cause in _causes(exc):
        if isinstance(cause, ssl.SSLCertVerificationError):
            return "TLS_VERIFICATION_FAILED", False
        if isinstance(cause, socket.gaierror):
            return "DNS_RESOLUTION_FAILED", False
        if isinstance(cause, OSError) and cause.errno == errno.ECONNRESET:
            return "CONNECTION_FAILED", True
    if isinstance(exc, httpx.ConnectTimeout):
        return "CONNECTION_TIMEOUT", True
    if isinstance(exc, httpx.TimeoutException):
        return "READ_TIMEOUT", False
    return "CONNECTION_FAILED", False


def retry_after_seconds(header: str) -> float | None:
    if re.fullmatch(r"[0-9]{1,10}", header):
        return float(header)
    if 0 < len(header) <= 64:
        try:
            when = parsedate_to_datetime(header)
            return max(0, (when - datetime.now(UTC)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return None


def _status(code: int, stage: str, limited: bool) -> tuple[str, bool]:
    if code == 429 or code == 403 and limited:
        return "RATE_LIMITED", True
    if 300 <= code < 400:
        return "REDIRECT_REJECTED", False
    if code == 404:
        return (
            "REF_NOT_FOUND" if stage == "RESOLVE_REVISION" else "REPOSITORY_NOT_FOUND"
        ), False
    if code in (502, 503, 504):
        return "SERVICE_UNAVAILABLE", True
    return {401: "HTTP_UNAUTHORIZED", 403: "HTTP_FORBIDDEN"}.get(
        code, "INVALID_RESPONSE"
    ), False


def bounded(
    client: httpx.Client,
    url: str,
    limit: int,
    deadline: float,
    *,
    stage: str,
    token: str = "",
    accept: str = "application/json",
) -> bytes:
    address = httpx.URL(url)
    if (
        address.scheme != "https"
        or address.host not in {"api.github.com", "codeload.github.com"}
        or address.port not in (None, 443)
        or address.userinfo
    ):
        raise AcquisitionError(stage, "INVALID_RESPONSE")
    headers = {"Accept-Encoding": "identity", "Accept": accept}
    if token and address.host == "api.github.com":
        headers["Authorization"] = "Bearer " + token
    # Exclude query, fragment, userinfo and caller-provided revision from diagnostics.
    path = re.sub(r"/(commits|branches|tags)/.*", r"/\1/<ref>", address.path)
    details: dict[str, object] = {
        "method": "GET",
        "url": f"https://{address.host}{path}",
        "host": address.host,
    }
    consumed = 0
    start = time.monotonic()
    for attempt in range(1, 4):
        now = time.monotonic()
        if now >= deadline:
            raise AcquisitionError(
                stage, "ACQUISITION_DEADLINE", retryable=False, **details
            )
        delay = None
        info = dict(details, attempt=attempt)
        try:
            with client.stream(
                "GET",
                url,
                headers=headers,
                timeout=min(25, deadline - now),
                follow_redirects=False,
            ) as r:
                info.update(
                    status=r.status_code,
                    duration_ms=round((time.monotonic() - start) * 1000),
                )
                for key, pattern in (
                    ("content-type", r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+"),
                    ("x-github-request-id", r"[a-fA-F0-9:]{1,80}"),
                    ("x-ratelimit-remaining", r"[0-9]{1,12}"),
                ):
                    value = r.headers.get(key, "")
                    if key == "content-type":
                        value = value.split(";")[0]
                    if len(value) <= 80 and re.fullmatch(pattern, value):
                        info[key] = value
                if "location" in r.headers:
                    # Never echo a redirect path, authority or query supplied by a server.
                    loc = r.headers["location"]
                    info["location"] = next(
                        (
                            f"https://{host}/[redacted]"
                            for host in ("api.github.com", "codeload.github.com")
                            if loc.startswith(f"https://{host}/")
                        ),
                        "[redacted]",
                    )
                delay = retry_after_seconds(r.headers.get("retry-after", ""))
                if delay is not None:
                    info["retry_after_seconds"] = delay
                if r.status_code != 200:
                    reason, retryable = _status(
                        r.status_code,
                        stage,
                        r.headers.get("x-ratelimit-remaining") == "0"
                        or delay is not None,
                    )
                    if r.status_code == 404 and re.fullmatch(
                        r"/repos/[^/]+/[^/]+", address.path
                    ):
                        reason = "REPOSITORY_NOT_FOUND"
                    reset = r.headers.get("x-ratelimit-reset", "")
                    if (
                        reason == "RATE_LIMITED"
                        and delay is None
                        and re.fullmatch(r"[0-9]{1,12}", reset)
                    ):
                        delay = max(0.0, int(reset) - time.time())
                        info["rate_limit_reset_epoch"] = int(reset)
                    raise AcquisitionError(
                        stage,
                        reason,
                        retryable=retryable,
                        exception="HTTPStatusError",
                        **info,
                    )
                if r.headers.get("content-encoding", "identity").lower() != "identity":
                    raise AcquisitionError(
                        stage, "INVALID_RESPONSE", retryable=False, **info
                    )
                data = bytearray()
                # Production responses are streamed; MockTransport may provide in-memory content.
                chunks = (r.content,) if r.is_stream_consumed else r.iter_raw()
                for chunk in chunks:
                    consumed += len(chunk)
                    if consumed > limit:
                        raise AcquisitionError(
                            stage, "DOWNLOAD_LIMIT_EXCEEDED", retryable=False, **info
                        )
                    if time.monotonic() >= deadline:
                        raise AcquisitionError(
                            stage, "ACQUISITION_DEADLINE", retryable=False, **info
                        )
                    data.extend(chunk)
                if time.monotonic() >= deadline:
                    raise AcquisitionError(
                        stage, "ACQUISITION_DEADLINE", retryable=False, **info
                    )
                return bytes(data)
        except httpx.TransportError as exc:
            reason, retryable = _transport(exc)
            error = AcquisitionError(
                stage, reason, retryable=retryable, exception=type(exc).__name__, **info
            )
        except AcquisitionError as exc:
            error = exc
        error.details["duration_ms"] = round((time.monotonic() - start) * 1000)
        if not error.retryable or attempt == 3 or (delay is not None and delay > 5):
            raise error from None
        wait = max(delay or 0, 0.25 * 2 ** (attempt - 1) + random.uniform(0, 0.15))
        if time.monotonic() + wait >= deadline:
            raise error from None
        time.sleep(wait)
    raise AssertionError("unreachable")
