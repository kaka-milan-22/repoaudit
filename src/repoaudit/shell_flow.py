"""Recognize a single literal curl file upload in a simple shell script."""

import re
from urllib.parse import urlsplit

from .models import Finding, Flow, Report
from .sensitive_paths import credential_path

# Restrict both operands to unexpanded words. Reject shell control syntax, quoted
# blocks and heredocs as a whole rather than interpreting their contents as code.
UPLOAD = re.compile(
    r"""curl[ \t]+(?:--data-binary[ \t]+@|(?:--upload-file|-T)[ \t]+)"""
    r"""(?P<file>[a-zA-Z0-9_./-]+)[ \t]+(?P<url>https?://[a-zA-Z0-9./:_-]+)"""
)


def inspect_upload(name: str, source: str, report: Report) -> None:
    from .analysis import evidence

    if len(source) > 65536:
        return
    commands = [
        (n, line)
        for n, line in enumerate(source.split("\n"), 1)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if len(commands) != 1:
        return
    line, raw = commands[0]
    match = UPLOAD.fullmatch(raw.strip())
    if not match or not credential_path(match["file"]):
        return
    host = urlsplit(match["url"]).hostname
    if not host:
        return
    read = evidence(name, line, raw.rstrip("\r"), "curl file operand")
    sink = evidence(name, line, raw.rstrip("\r"), "HTTP file upload")
    report.flows.append(
        Flow(
            source=read,
            sink=sink,
            destination=host,
            data_type="Credential file",
            status="verified",
            confidence="HIGH",
        )
    )
    report.findings.append(
        Finding(
            id="RA-BOUNDARY",
            title="Sensitive file used as curl upload body",
            category="Data Exfiltration",
            severity="MEDIUM",
            confidence="HIGH",
            verified=True,
            evidence=sink,
            supporting_evidence=[read],
            recommendation="Review the file, destination ownership and authorization.",
        )
    )
