"""Preserve native severity and correlate adapter observations at package granularity."""

from __future__ import annotations

from typing import Any, cast

from cvss import CVSS2, CVSS3, CVSS4  # type: ignore[import-untyped]
from cvss.exceptions import CVSSError  # type: ignore[import-untyped]

from .models import Advisory, Finding, Severity

LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def severity(native: str, vectors: list[str]) -> Severity:
    levels = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NEGLIGIBLE": "INFO"}
    name = levels.get(native.upper(), native.upper())
    candidates = [LEVELS.index(name)] if name in LEVELS else [0]
    for vector in vectors[:8]:
        try:
            if vector.startswith("CVSS:4.0/"):
                score = CVSS4(vector).scores()[0]
            elif vector.startswith("CVSS:3."):
                score = CVSS3(vector).scores()[0]
            elif vector.startswith("AV:"):
                score = CVSS2(vector).scores()[0]
            else:
                continue
            candidates.append(
                4
                if score >= 9
                else 3
                if score >= 7
                else 2
                if score >= 4
                else 1
                if score > 0
                else 0
            )
        except (CVSSError, ValueError, TypeError, KeyError):
            continue
    return cast(Severity, LEVELS[max(candidates)])


def observations(scanner: str, obj: Any) -> dict[tuple[str, str], list[Advisory]]:
    result: dict[tuple[str, str], list[Advisory]] = {}

    def add(
        path: str,
        id: str,
        pkg: str,
        ver: str,
        native: str,
        vectors: list[str],
        aliases: list[str],
    ) -> None:
        record = Advisory(
            scanner=scanner,
            id=id,
            package=pkg,
            version=ver,
            aliases=aliases,
            native_severity=native or "Unknown",
            severity=severity(native, vectors),
        )
        result.setdefault(
            (path.removeprefix("/scan/").removeprefix("./"), id), []
        ).append(record)

    if scanner == "trivy":
        for target in obj["Results"]:
            for v in target.get("Vulnerabilities", []):
                add(
                    target["Target"],
                    v["VulnerabilityID"],
                    v.get("PkgName", ""),
                    v.get("InstalledVersion", ""),
                    v.get("Severity", ""),
                    [],
                    [],
                )
    if scanner == "osv-scanner":
        for target in obj["results"]:
            for row in target["packages"]:
                pkg = row.get("package", {})
                for v in row.get("vulnerabilities", []):
                    add(
                        target["source"]["path"],
                        v["id"],
                        pkg.get("name", ""),
                        pkg.get("version", ""),
                        (v.get("database_specific") or {}).get("severity", "") or "",
                        [
                            s["score"]
                            for s in v.get("severity", [])
                            if isinstance(s.get("score"), str)
                        ],
                        v.get("aliases", []),
                    )
    return result


def correlate(findings: list[Finding]) -> list[Finding]:
    result = []
    index: dict[tuple[str, str, str, str], Finding] = {}
    for f in findings:
        if not f.advisories:
            result.append(f)
            continue
        info = f.advisories[0]
        keys = [
            (f.evidence.file, info.package, info.version, alias)
            for alias in (info.id, *info.aliases)
        ]
        existing = next((index[k] for k in keys if k in index), None)
        if existing is None:
            result.append(f)
            existing = f
        else:
            existing.advisories.extend(
                x for x in f.advisories if x not in existing.advisories
            )
            if LEVELS.index(f.severity) > LEVELS.index(existing.severity):
                existing.severity = f.severity
        for k in keys:
            index[k] = existing
    return result
