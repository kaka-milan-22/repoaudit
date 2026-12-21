"""Mask identifiable credential material before exporting scanner or provider text."""

import re
from typing import Any

from .models import Report

TOKEN = re.compile(
    r"(?i)\b(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|sk-(?:proj-|svcacct-)?[\w-]{20,}|AKIA[A-Z0-9]{16})\b"
)
BEARER = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
USERINFO = re.compile(r"(https?://)[^/@\s]+:[^/@\s]+@")
PARAM = re.compile(
    r"(?i)([?&](?:token|api_key|access_token|signature|x-amz-signature)=)[^#&\s]+"
)
FIELDS = {
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "aws_secret_access_key",
    "aws_session_token",
    "api-key",
    "apikey",
    "authorization",
    "client_secret",
    "secret",
    "token",
    "api_key",
    "access_token",
    "refresh_token",
    "secretaccesskey",
}


def clean(value: Any) -> Any:
    if isinstance(value, str):
        return PARAM.sub(
            r"\1[REDACTED]",
            USERINFO.sub(
                r"\1[REDACTED]@",
                BEARER.sub(r"\1[REDACTED]", TOKEN.sub("[REDACTED]", value)),
            ),
        )
    if isinstance(value, list):
        return [clean(x) for x in value]
    if isinstance(value, dict):
        return {
            clean(k): "[REDACTED]"
            if str(k).casefold() in FIELDS and isinstance(v, str)
            else clean(v)
            for k, v in value.items()
        }
    return value


def sanitized(r: Report) -> Report:
    return Report.model_validate(clean(r.model_dump()))
