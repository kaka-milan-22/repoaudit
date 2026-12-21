"""Fixed, local-only Semgrep rules. Policy pins are independent of the engine pin."""

import hashlib
import json
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any

import yaml

from .models import Category, Severity

_MANIFEST_SHA256 = "459bc245b7b5d6092795eb0df7c7399221ac9d6eea76d1622987262a45ed5618"


@dataclass(frozen=True)
class RuleInfo:
    id: str
    risk: str
    category: Category
    severity: Severity
    recommendation: str
    cwe: tuple[str, ...]
    source: str
    source_sha256: str
    languages: tuple[str, ...]


# Local triage priorities. A pattern hit alone cannot establish control of an
# input, a bypass, reachable execution or intent, even for upstream ERROR rules.
_GUIDANCE: dict[str, tuple[Category, Severity, str]] = {
    "Dynamic Evaluation": (
        "Remote Code Execution",
        "MEDIUM",
        "Trace the expression to its origin. Prefer a data parser or an explicit dispatch table.",
    ),
    "Command Injection": (
        "Remote Code Execution",
        "MEDIUM",
        "Check shell interpretation and argument boundaries. Use a fixed program and separate arguments without a shell.",
    ),
    "Executable Selection": (
        "Remote Code Execution",
        "MEDIUM",
        "Check who selects the executable. Restrict it to approved programs with trusted absolute paths.",
    ),
    "Unsafe Deserialization": (
        "Remote Code Execution",
        "MEDIUM",
        "Verify the input trust boundary and loader version. Use a data-only decoder for untrusted bytes.",
    ),
    "SQL Injection": (
        "Scanner Finding",
        "MEDIUM",
        "Check whether untrusted values change query text. Bind values and allowlist dynamic identifiers.",
    ),
    "Path Traversal": (
        "Access Control",
        "MEDIUM",
        "Check the resolved destination at access time, including absolute paths and symlinks. Confine access to a trusted root.",
    ),
    "Archive Traversal": (
        "Access Control",
        "MEDIUM",
        "Check each archive entry before extraction. Reject paths and links outside the destination directory.",
    ),
    "TLS Verification": (
        "Cryptography",
        "MEDIUM",
        "Check the effective client configuration. Enable certificate and hostname verification with trusted roots.",
    ),
    "TLS Version": (
        "Cryptography",
        "MEDIUM",
        "Verify the effective TLS version range and require a supported minimum version.",
    ),
    "SSH Verification": (
        "Cryptography",
        "MEDIUM",
        "Check the active SSH client configuration. Verify the server against a trusted host key or certificate authority.",
    ),
    "Weak Password Hash": (
        "Cryptography",
        "MEDIUM",
        "Confirm the value is a password used for authentication. Use a salted, adaptive password hash for storage.",
    ),
    "XSS": (
        "Scanner Finding",
        "MEDIUM",
        "Trace markup to its source and sanitizer. Prefer textContent when the output should be plain text.",
    ),
    "SSRF": (
        "Scanner Finding",
        "MEDIUM",
        "Verify who controls the destination. Apply egress restrictions to resolved addresses and redirects.",
    ),
    "JWT Verification": (
        "Access Control",
        "LOW",
        "Before trusting decoded claims, confirm signature, issuer, audience and expiration checks.",
    ),
    "CORS": (
        "Access Control",
        "LOW",
        "Check the actual response headers and browser behavior. Limit credentialed requests to approved origins.",
    ),
    "Public Environment Variable": (
        "Privacy",
        "LOW",
        "Confirm whether this value is private and included in client assets. Keep sensitive configuration on the server.",
    ),
    "Cargo Execution": (
        "Supply Chain",
        "LOW",
        "Check whether the Cargo command actually runs and which project it selects. Isolate builds of untrusted inputs.",
    ),
    "Obfuscated Identifier": (
        "Scanner Finding",
        "INFO",
        "Review naming and generated-code provenance before attributing intent to the declaration.",
    ),
}


def _read(name: str, expected: str) -> bytes:
    try:
        raw = files("repoaudit").joinpath("semgrep", name).read_bytes()
    except OSError as exc:
        raise ValueError("Semgrep policy resource unavailable") from exc
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Semgrep policy digest mismatch")
    return raw


def _load() -> tuple[dict[str, Any], bytes]:
    # Check the manifest before using any name or digest from it. Never look
    # for a replacement in the repository, registry or host configuration.
    manifest = json.loads(_read("manifest.json", _MANIFEST_SHA256))
    for name, source in manifest["sources"].items():
        _read(f"LICENSE.{name}", source["license_sha256"])
    return manifest, _read("rules.yaml", manifest["sha256"])


def policy_bytes() -> bytes:
    """Verify every file on each staging operation, then return the exact bytes to mount."""
    return _load()[1]


@cache
def _rules() -> dict[str, RuleInfo]:
    manifest, policy = _load()
    rules = {}
    for entry, raw in zip(
        manifest["rules"], yaml.safe_load(policy)["rules"], strict=True
    ):
        key = entry["id"]
        if key in rules or key != raw["id"]:
            raise ValueError("Semgrep policy and manifest disagree")
        category, severity, recommendation = _GUIDANCE[entry["risk"]]
        rules[key] = RuleInfo(
            key,
            entry["risk"],
            category,
            severity,
            recommendation,
            tuple(entry["cwe"]),
            entry["source"],
            entry["source_sha256"],
            tuple(raw["languages"]),
        )
    return rules


def rule_info(check_id: str) -> RuleInfo:
    """Accept only a known rule ID and the exact prefix added for /policy/semgrep.yaml."""
    if isinstance(check_id, str):
        info = _rules().get(check_id.removeprefix("policy."))
        if info:
            return info
    raise ValueError("Unknown Semgrep policy rule")


def provenance() -> dict[str, object]:
    """Return compact JSON-safe provenance, with the manifest pin for per-rule detail."""
    manifest, _ = _load()
    rules = _rules().values()
    return {
        "version": manifest["version"],
        "sha256": manifest["sha256"],
        "manifest_sha256": _MANIFEST_SHA256,
        "tested_semgrep": manifest["tested_semgrep"],
        "rule_count": len(rules),
        "languages": sorted({lang for info in rules for lang in info.languages}),
        "risks": sorted({info.risk for info in rules}),
        "sources": manifest["sources"],
    }
