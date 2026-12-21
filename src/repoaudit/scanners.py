"""Run explicit digest-pinned scanner images against a disposable text-only projection."""

import asyncio
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import uuid
from collections.abc import Collection
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from . import trivy_refresh
from .acquisition import Snapshot, external_tool
from .advisories import observations
from .analysis import evidence
from .assessment import database_window
from .config import Config, PinnedBinary, ScannerName, private_state
from .docker_host import docker_host
from .models import Category, Check, Finding, Report
from .projection import FileCoverage, Projection
from .secret_context import classify
from .semgrep_policy import policy_bytes, provenance, rule_info
from .semgrep_recovery import supplemental

CATALOG: dict[str, dict[str, str]] = json.loads(
    files("repoaudit").joinpath("scanner-lock.json").read_bytes()
)


def official_config(config: Config) -> Config:
    return config.model_copy(
        update={
            "scanner_images": {name: item["image"] for name, item in CATALOG.items()}
        }
    )


@dataclass(frozen=True)
class Adapter:
    name: ScannerName
    args: tuple[str, ...]
    category: Category
    format: str


ADAPTERS = (
    Adapter(
        "gitleaks",
        (
            "dir",
            "/scan",
            "--no-banner",
            "--redact=100",
            "--exit-code=0",
            "--ignore-gitleaks-allow",
            "--report-format=json",
            "--report-path=/dev/stdout",
        ),
        "Credential Theft",
        "gitleaks",
    ),
    Adapter(
        "semgrep",
        (
            "scan",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--config=/policy/semgrep.yaml",
            "--json",
            "/scan",
        ),
        "Remote Code Execution",
        "semgrep",
    ),
    Adapter(
        "trivy",
        (
            "fs",
            "--skip-db-update",
            "--offline-scan",
            "--include-dev-deps",
            "--skip-java-db-update",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "/scan",
        ),
        "Known Vulnerability",
        "trivy",
    ),
    Adapter(
        "osv-scanner",
        ("scan", "source", "--offline", "--format", "json", "-r", "/scan"),
        "Known Vulnerability",
        "osv",
    ),
    Adapter("syft", ("dir:/scan", "-o", "syft-json"), "Supply Chain", "syft"),
    Adapter(
        "scorecard",
        (
            "--local=/scan",
            "--checks=Pinned-Dependencies",
            "--format=json",
            "--show-details",
        ),
        "Supply Chain",
        "scorecard",
    ),
)


def stage_binary(pin: PinnedBinary, target: Path) -> None:
    from .integrity import copy_input, verify_sha256

    copy_input(Path(pin.path), target, 256 << 20)
    with target.open("rb") as file:
        if file.read(4) != b"\x7fELF":
            raise ValueError(
                "local scanner must be a Linux binary for container execution"
            )
        file.seek(0)
        if not verify_sha256(file, pin.sha256):
            raise ValueError("scanner executable digest mismatch")
    target.chmod(0o555)


def scorecard_checks(obj: Any) -> list[dict[str, Any]]:
    checks = obj["checks"]
    if not isinstance(checks, list) or not checks:
        raise ValueError("missing Scorecard checks")
    results = []
    for row in checks:
        score = row["score"]
        why = row.get("reason", "")
        name = row["name"]
        if (
            type(score) is not int
            or not -1 <= score <= 10
            or not isinstance(why, str)
            or not isinstance(name, str)
        ):
            raise ValueError("invalid Scorecard check")
        status = "PASS" if score == 10 else "FINDINGS"
        if score == -1:
            status = (
                "NOT_APPLICABLE"
                if why.lower().strip()
                in {"no dependencies found", "no applicable dependencies found"}
                else "INCONCLUSIVE"
            )
        # Preserve ordinary Scorecard language, never echo paths, control codes or token-like substrings.
        safe = re.sub(r"[^a-zA-Z0-9 ,.:_-]|[A-Za-z0-9_-]{20,}", "[redacted]", why[:512])
        if any(t in why for t in ("=", "/", "@")):
            safe = "[diagnostic withheld]"
        results.append(
            {
                "name": name,
                "score": score,
                "reason": safe,
                "reason_sha256": hashlib.sha256(why.encode()).hexdigest(),
                "status": status,
            }
        )
    return results


def parse(a: Adapter, obj: Any) -> list[tuple[str, int, str]]:
    if isinstance(obj, dict) and obj.get("version") == "2.1.0":
        rows = []
        runs = obj["runs"]
        if not isinstance(runs, list) or not runs:
            raise ValueError("missing SARIF runs")
        for run in runs:
            invocations = run.get("invocations", [])
            if not isinstance(invocations, list) or any(
                not isinstance(inv, dict) or inv.get("executionSuccessful") is not True
                for inv in invocations
            ):
                raise ValueError("incomplete SARIF run")
            if not isinstance(run["results"], list):
                raise TypeError("invalid SARIF results")
            for result in run["results"]:
                loc = result["locations"][0]["physicalLocation"]
                rows.append(
                    (
                        unquote(loc["artifactLocation"]["uri"]),
                        loc["region"]["startLine"],
                        result["ruleId"],
                    )
                )
        return rows
    if a.format == "gitleaks":
        if not isinstance(obj, list):
            raise TypeError
        return [(x["File"], x["StartLine"], x["RuleID"]) for x in obj]
    if a.format == "semgrep":
        if obj["errors"] != [] or not isinstance(obj["results"], list):
            raise ValueError
        return [(x["path"], x["start"]["line"], x["check_id"]) for x in obj["results"]]
    if a.format == "trivy":
        if obj.get("SchemaVersion") != 2:
            raise ValueError
        return [
            (x["Target"], 1, v["VulnerabilityID"])
            for x in obj.get("Results", [])
            for v in x.get("Vulnerabilities", [])
        ]
    if a.format == "osv":
        if not isinstance(obj["results"], list):
            raise ValueError("invalid OSV results")
        return [
            (x["source"]["path"], 1, v["id"])
            for x in obj["results"]
            for p in x["packages"]
            for v in p.get("vulnerabilities", [])
        ]
    if a.format == "scorecard":
        scorecard_checks(obj)
        return []
    if not isinstance(obj["artifacts"], list):
        raise TypeError
    return []


# Retain only allowlisted diagnostics from the child's stderr.
ERR = ContextVar("scanner_diagnostic", default=("", ""))
REMEDY = {
    "IMAGE_NOT_AVAILABLE": "Prepare the pinned image before scanning.",
    "DOCKER_SOCKET_UNAVAILABLE": "Start the local Docker engine and check socket access.",
    "NETWORK_REQUIRED": "This operation needs network access. Use an independently authorized preparation or metadata task.",
    "DATABASE_UNAVAILABLE": "Prepare the trusted offline database.",
    "AUTHENTICATION_REQUIRED": "Check authorization in the separate preparation task.",
    "RATE_LIMITED": "Retry the authorized task after the provider limit resets.",
    "TIMEOUT": "Review the scanner time budget.",
    "INCONCLUSIVE_CHECK": "Inspect the supported offline check inputs.",
    "UNSUPPORTED_MANIFEST": "Verify lockfile format and scanner support.",
    "RESOURCE_LIMIT_EXCEEDED": "Review scanner resource limits.",
    "INVALID_OUTPUT": "Check scanner version, supported inputs and JSON protocol.",
    "NON_ZERO_EXIT": "Check the scanner prerequisites and its exit code.",
    "PERMISSION_DENIED": "Check socket and read-only projection permissions.",
    "NO_PACKAGE_SOURCES": "Provide supported, pinned dependency inputs.",
    "UNKNOWN_ERROR": "Inspect the local scanner installation and input coverage.",
    "INVALID_POLICY": "Restore the verified Semgrep policy files from the trusted RepoAudit distribution.",
}


def diagnostic(data: bytes) -> tuple[str, str]:
    low = data.lower()
    for reason, markers in [
        ("PERMISSION_DENIED", (b"permission denied",)),
        (
            "UNSUPPORTED_MANIFEST",
            (b"unsupported lockfile version", b"unsupported manifest"),
        ),
        ("RESOURCE_LIMIT_EXCEEDED", (b"out of memory", b"cannot allocate memory")),
        (
            "DOCKER_SOCKET_UNAVAILABLE",
            (
                b"cannot connect to the docker daemon",
                b"docker.sock: connect",
                b"is the docker daemon running",
            ),
        ),
        ("IMAGE_NOT_AVAILABLE", (b"no such image", b"unable to find image")),
        ("RATE_LIMITED", (b"rate limit", b"too many requests")),
        ("AUTHENTICATION_REQUIRED", (b"unauthorized", b"authentication required")),
        ("NETWORK_REQUIRED", (b"network is unreachable", b"network access required")),
        ("DATABASE_UNAVAILABLE", (b"database not found", b"database is missing")),
    ]:
        for marker in markers:
            if marker in low:
                return reason, marker.decode()
    if b"No package sources found, --help for usage information." in data.splitlines():
        return "NO_PACKAGE_SOURCES", "No package sources found."
    return "", "Unrecognized stderr withheld." if data else ""


class OutputLimit(ValueError):
    """The scanner exceeded its bounded stdout buffer."""


def trivy_rows(obj: Any, files: Collection[str]) -> tuple[dict[str, Any], int]:
    if not isinstance(obj, dict) or obj.get("SchemaVersion") != 2:
        raise ValueError("UNSUPPORTED_SCHEMA")
    targets = obj.get("Results", [])
    if not isinstance(targets, list):
        raise TypeError("ADAPTER_PARSE_FAILED")
    accepted = []
    rejected = 0
    for target in targets:
        if not isinstance(target, dict) or not isinstance(
            target.get("Vulnerabilities", []), list
        ):
            rejected += 1
            continue
        path = target.get("Target")
        vulns = target.get("Vulnerabilities", [])
        if (
            not isinstance(path, str)
            or path.removeprefix("/scan/").removeprefix("./") not in files
        ):
            rejected += max(len(vulns), 1)
            continue
        good = []
        for row in vulns:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("VulnerabilityID"), str)
                or not 0 < len(row["VulnerabilityID"]) <= 200
            ):
                rejected += 1
                continue
            try:
                observations(
                    "trivy", {"Results": [{**target, "Vulnerabilities": [row]}]}
                )
            except (ValueError, TypeError, AttributeError, KeyError):
                rejected += 1
                continue
            good.append(row)
        accepted.append({**target, "Vulnerabilities": good})
    return {**obj, "Results": accepted}, rejected


Location = tuple[str, int, str, int | None]


def locations(
    a: Adapter,
    obj: Any,
    rows: list[tuple[str, int, str]],
    projection: Projection,
    image: str,
    digest: str,
    catalog_binary: bool,
) -> dict[Location, list[dict[str, object]]]:
    """Deduplicate identical positions only. Keep raw Gitleaks coordinates."""
    result: dict[Location, list[dict[str, object]]] = {}
    for i, (raw, line, rule) in enumerate(rows):
        path = raw.removeprefix("/scan/").removeprefix("./")
        if (
            path not in projection.index
            or type(line) is not int
            or line < 1
            or not isinstance(rule, str)
            or not 0 < len(rule) <= 200
        ):
            raise ValueError("invalid scanner location")
        column = None
        details: dict[str, object] = {}
        if a.format == "gitleaks" and isinstance(obj, list):
            row = obj[i]
            column = row.get("StartColumn")
            if any(
                type(row[k]) is not int
                for k in ("StartLine", "EndLine", "StartColumn", "EndColumn")
                if k in row
            ) or ("Entropy" in row and type(row["Entropy"]) not in {int, float}):
                raise ValueError("invalid Gitleaks evidence")
            details = {
                k: row[k]
                for k in (
                    "RuleID",
                    "StartLine",
                    "EndLine",
                    "StartColumn",
                    "EndColumn",
                    "Entropy",
                )
                if k in row
            }
            details.update(scanner=a.name, image=image, report_sha256=digest)
            # Gitleaks 8.30.1 includes the preceding newline in columns after line 1.
            if catalog_binary and line > 1 and type(column) is int and column > 1:
                column -= 1
        elif a.format == "semgrep" and obj.get("version") != "2.1.0":
            column = obj["results"][i]["start"].get("col")
        if column is not None and (type(column) is not int or column < 1):
            raise ValueError("invalid scanner column")
        records = result.setdefault((path, line, rule, column), [])
        if details:
            records.append(details)
    return result


def unicode_column(text: str, byte_column: int) -> int:
    """Convert a one-based UTF-8 byte column, failing on invalid boundaries."""
    if text.isascii() and byte_column <= len(text) + 1:
        return byte_column
    raw = text.encode()
    if byte_column > len(raw) + 1:
        raise ValueError("scanner column outside source line")
    return len(raw[: byte_column - 1].decode()) + 1


async def capture(args: list[str], timeout: int) -> tuple[int, bytes]:
    ERR.set(("", ""))
    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd="/",
        env={"PATH": os.defpath, "HOME": "/nonexistent"},
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(timeout):
            assert proc.stdout and proc.stderr

            async def collect(
                stream: asyncio.StreamReader, limit: int, strict: bool
            ) -> bytes:
                buffer = bytearray()
                while chunk := await stream.read(65536):
                    if strict and len(buffer) + len(chunk) > limit:
                        raise OutputLimit("scanner output budget exceeded")
                    buffer.extend(chunk[: max(0, limit - len(buffer))])
                return bytes(buffer)

            tasks = [
                asyncio.create_task(collect(proc.stdout, 8 << 20, True)),
                asyncio.create_task(collect(proc.stderr, 16384, False)),
            ]
            try:
                stdout, stderr = await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            ERR.set(diagnostic(stderr))
            return await proc.wait(), stdout
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()


async def scanners(s: Snapshot, r: Report, c: Config, enabled: bool) -> None:
    docker_cli = external_tool(shutil.which("docker"), s.repository)
    projection = Projection(s.files)
    r.metadata["scanner_projection"] = projection.manifest()
    coverage: dict[str, dict[str, object]] = {}
    r.metadata["scanner_coverage"] = coverage
    active = []
    for a in ADAPTERS:
        status, reason = activation(c, a.name, enabled, docker_cli)
        if status == "ENABLED" and not projection.index:
            status, reason = (
                "NO_ELIGIBLE_SOURCE",
                "No files in the isolated projection.",
            )
        if status != "ENABLED":
            r.checks.append(
                Check(
                    name=a.name,
                    status="SKIPPED"
                    if status in {"DISABLED", "NOT_REQUESTED", "NO_ELIGIBLE_SOURCE"}
                    else "NOT_AVAILABLE",
                    execution_status=status,
                    detail=reason,
                )
            )
            coverage[a.name] = FileCoverage(projection).receipt(r.checks[-1])
        else:
            active.append(a)
    if not active or docker_cli is None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "scan"
        policy = root / "policy"
        source.mkdir()
        policy.mkdir()
        try:
            projection.stage(source, s.files)
        except OSError:
            for a in active:
                check = Check(
                    name=a.name,
                    status="FAILED",
                    detail="ambiguous or unavailable projection path",
                )
                r.checks.append(check)
                coverage[a.name] = FileCoverage(projection).receipt(check)
            return

        docker = [
            docker_cli,
            docker_host(),
            "--config",
            str(policy),
        ]

        receipts: dict[str, dict[str, object]] = {}
        r.metadata["scanner_attempts"] = receipts

        async def run(a: Adapter) -> None:
            file_coverage = FileCoverage(projection)
            name = "repoaudit-" + uuid.uuid4().hex
            timeout = c.scanner_timeouts.get(a.name, c.timeout)
            receipt: dict[str, object] = {
                "timeout_seconds": timeout,
                "attempt": 1,
                "container": name,
                "parallelism": c.scanner_parallelism,
            }
            receipts[a.name] = receipt
            img = c.scanner_images[a.name]
            catalog_binary = (
                img == CATALOG[a.name]["image"] and a.name not in c.scanner_binaries
            )
            start = time.monotonic()
            code = None
            reason = "UNKNOWN_ERROR"
            detail = ""
            kind = "SCANNER_EXECUTION_FAILED"
            rejected = 0
            empty_targets = False
            ERR.set(("", ""))
            try:
                options = []
                args = list(a.args)
                if a.name == "semgrep":
                    reason = kind = "INVALID_POLICY"
                    (policy / "semgrep.yaml").write_bytes(policy_bytes())
                    policy_manifest = provenance()
                    r.metadata["semgrep_policy"] = policy_manifest
                    receipt["policy_sha256"] = policy_manifest["sha256"]
                    reason = "UNKNOWN_ERROR"
                    kind = "SCANNER_EXECUTION_FAILED"
                if img == CATALOG[a.name]["image"]:
                    if a.name != "trivy" and not database_ready(a.name):
                        reason = "DATABASE_UNAVAILABLE"
                        raise ValueError("incomplete offline database")
                    if a.name == "osv-scanner":
                        db = private_state() / "databases" / "osv"
                        manifest = db / "manifest.json"
                        if (
                            db.resolve() != db
                            or manifest.is_symlink()
                            or not manifest.is_file()
                        ):
                            reason = "DATABASE_UNAVAILABLE"
                            raise ValueError("OSV databases not prepared")
                        options += [
                            "-e",
                            "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db",
                            "-v",
                            str(db / "osv-scalibr") + ":/db/osv-scalibr:ro",
                        ]
                        r.metadata["osv_databases"] = json.loads(manifest.read_text())
                    if a.name == "semgrep" and a.name not in c.scanner_binaries:
                        options += ["--entrypoint", "semgrep"]
                        # Report skipped paths and bypass built-in test/vendor exclusions.
                        args[1:1] = ["--verbose", "--x-ignore-semgrepignore-files"]
                    if a.name == "trivy":
                        reason = "DATABASE_UNAVAILABLE"
                        selected = trivy_refresh.selection()
                        if selected:
                            r.metadata["trivy_refresh"] = selected
                        database, db_info = await asyncio.to_thread(
                            trivy_refresh.snapshot, selected
                        )
                        options += ["-v", str(database) + ":/cache/db:ro"]
                        args[1:1] = ["--cache-dir", "/cache"]
                        r.metadata["trivy_database"] = db_info
                        reason = "UNKNOWN_ERROR"
                if a.name in c.scanner_binaries:
                    pin = c.scanner_binaries[a.name]
                    dest = policy / ("binary-" + a.name)
                    stage_binary(pin, dest)
                    options += ["--entrypoint", "/policy/" + dest.name]
                    r.metadata["local_binary_" + a.name] = pin.sha256
                cmd = [
                    *docker,
                    "run",
                    "--rm",
                    "--pull=never",
                    "--name",
                    name,
                    "--network=none",
                    "--read-only",
                    "--user=65532:65532",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--memory=1g",
                    "--cpus=1",
                    "--pids-limit=64",
                    "--tmpfs",
                    "/tmp:rw,noexec,nosuid,mode=1777,size=128m",
                    "-e",
                    "HOME=/tmp",
                    "-e",
                    "SYFT_CHECK_FOR_APP_UPDATE=false",
                    "-e",
                    "SEMGREP_SETTINGS_FILE=/tmp/settings.yml",
                    "-w",
                    "/tmp",
                    "-v",
                    f"{source}:/scan:ro",
                    "-v",
                    f"{policy}:/policy:ro",
                    *options,
                    img,
                    *args,
                ]
                file_coverage.submitted = True
                code, out = await capture(cmd, timeout)
                if (
                    a.format == "osv"
                    and code == 128
                    and img == CATALOG[a.name]["image"]
                    and a.name not in c.scanner_binaries
                    and ERR.get()[0] == "NO_PACKAGE_SOURCES"
                ):
                    file_coverage.confirmed = True
                    r.checks.append(
                        Check(
                            name=a.name,
                            status="SKIPPED",
                            execution_status="NO_PACKAGES_FOUND",
                            exit_code=code,
                            version=img,
                            duration_seconds=round(time.monotonic() - start, 3),
                            detail="No package versions extracted from the offline source projection. Dependency coverage unavailable.",
                        )
                    )
                    return
                if code != 0 and not (a.format == "osv" and code == 1):
                    reason = ERR.get()[0] or "NON_ZERO_EXIT"
                    raise ValueError
                reason = "INVALID_OUTPUT"
                kind = "INVALID_JSON"
                try:
                    obj = json.loads(out)
                except json.JSONDecodeError as exc:
                    if out.strip() and (
                        exc.pos >= len(exc.doc.rstrip())
                        or exc.msg.startswith("Unterminated string")
                    ):
                        kind = "OUTPUT_TRUNCATED"
                    raise
                kind = "ADAPTER_PARSE_FAILED"
                if a.format == "trivy":
                    if not isinstance(obj, dict) or obj.get("SchemaVersion") != 2:
                        kind = "UNSUPPORTED_SCHEMA"
                        raise ValueError
                    obj, rejected = trivy_rows(obj, projection.index)
                    empty_targets = not obj["Results"]
                raw_digest = hashlib.sha256(out).hexdigest()
                # Preserve valid results on partial Semgrep parses without treating
                # the run as complete or retaining raw diagnostic messages.
                semgrep_errors = 0
                if (
                    a.format == "semgrep"
                    and obj.get("version") != "2.1.0"
                    and isinstance(obj.get("errors"), list)
                ):
                    if (
                        catalog_binary
                        and obj.get("version", CATALOG["semgrep"]["version"])
                        != CATALOG["semgrep"]["version"]
                    ):
                        raise ValueError("unexpected Semgrep catalog version")
                    semgrep_errors = len(obj["errors"])
                    rows = parse(a, {**obj, "errors": []})
                else:
                    rows = parse(a, obj)
                if code and not rows:
                    raise ValueError("scanner error without evidence")
                advisory_map = (
                    observations(a.name, obj)
                    if not (isinstance(obj, dict) and obj.get("version") == "2.1.0")
                    else {}
                )
                positions = locations(
                    a, obj, rows, projection, img, raw_digest, catalog_binary
                )
                file_coverage.observe(a.name, obj, {p[0] for p in positions})
                if (
                    a.name == "semgrep"
                    and catalog_binary
                    and file_coverage.parse_regions
                ):
                    extra: dict[str, object] = {}
                    receipt["supplemental"] = extra
                    recovered = await supplemental(
                        capture=capture,
                        cmd=cmd,
                        docker=docker,
                        source=source,
                        files=s.files,
                        paths=list(projection.index),
                        regions=file_coverage.parse_regions,
                        receipt=extra,
                        deadline=start + timeout,
                        version=CATALOG["semgrep"]["version"],
                    )
                    for location, supplemental_record in recovered.items():
                        positions.setdefault(location, [supplemental_record])
                findings = []
                current_path = ""
                lines: list[str] = []
                for path, line, rule, column in sorted(
                    positions, key=lambda p: (p[0], p[1], p[3] or 0)
                ):
                    if path != current_path:
                        current_path = path
                        lines = s.files[path].split("\n")
                    content = lines[line - 1].rstrip("\r")
                    ev = evidence(path, line, content, rule)
                    if column is not None:
                        ev.column = unicode_column(content, column)
                    records = advisory_map.get((path, rule), [])
                    if records:
                        for record in records:
                            record.evidence = ev
                            record.provenance["database_snapshot"] = (
                                r.metadata.get("trivy_database")
                                if a.name == "trivy"
                                else (r.metadata.get("osv_databases") or {})
                            )
                            record.provenance["scanner_image"] = img
                            record.provenance["scanner_json_sha256"] = raw_digest
                            findings.append(
                                Finding(
                                    id=a.name + "/" + rule,
                                    category=a.category,
                                    severity=record.severity,
                                    confidence="MEDIUM",
                                    title=rule,
                                    evidence=ev,
                                    advisories=[record],
                                    recommendation="Verify the installed version, affected range and reachability in the referenced manifest.",
                                )
                            )
                    else:
                        findings.append(
                            Finding(
                                id=a.name + "/" + rule,
                                category=a.category,
                                severity="MEDIUM",
                                confidence="MEDIUM",
                                title=rule,
                                evidence=ev,
                                recommendation="Validate scanner evidence against the pinned source revision.",
                            )
                        )
                    if a.format == "semgrep":
                        info = rule_info(rule)
                        signal = findings[-1]
                        signal.title = info.risk + " · " + info.id
                        signal.category = info.category
                        signal.severity = info.severity
                        signal.weaknesses = list(info.cwe)
                        signal.classification_basis = info.risk
                        signal.recommendation = info.recommendation
                        if supplemental_records := positions[path, line, rule, column]:
                            signal.scanner_evidence = supplemental_records
                            signal.verification = "PARTIAL_PATH"
                            signal.analysis_limit = "Isolated subexpression only. The primary parser reported incomplete syntax coverage."
                    if a.format == "gitleaks":
                        signal = findings[-1]
                        signal.scanner_evidence = positions[path, line, rule, column]
                        signal.secret_classification, signal.classification_basis = (
                            classify(path, s.files[path], line, rule)
                        )
                        if signal.secret_classification in {
                            "SYNTHETIC_TEST_SECRET",
                            "PLACEHOLDER",
                            "DOCUMENTATION_EXAMPLE",
                        }:
                            signal.severity = "INFO"
                individual = []
                policy_findings = False
                if a.format == "scorecard":
                    r.metadata["scorecard_file_checks"] = {
                        x["name"]: x["score"] for x in obj["checks"]
                    }
                    individual = scorecard_checks(obj)
                    policy_findings = any(x["status"] == "FINDINGS" for x in individual)
                if a.format == "semgrep" and not semgrep_errors:
                    semgrep_errors = sum(
                        status in {"FAILED", "TIMEOUT"}
                        for status, _ in file_coverage.observed.values()
                    )
                if a.format == "syft":
                    r.changes["dependencies"] = sorted(
                        set(r.changes["dependencies"])
                        | {f"{p['name']}@{p['version']}" for p in obj["artifacts"]}
                    )
                file_coverage.confirmed = True
                r.findings.extend(findings)
                r.checks.append(
                    Check(
                        name=a.name,
                        execution_status="NO_MANIFEST_TARGETS"
                        if empty_targets
                        else "COMPLETED",
                        individual_checks=individual,
                        failure_reason="INVALID_OUTPUT"
                        if rejected
                        else "INCOMPLETE_ANALYSIS"
                        if semgrep_errors
                        else None,
                        failure_kind="ADAPTER_PARSE_FAILED"
                        if rejected
                        else "SCANNER_DIAGNOSTICS"
                        if semgrep_errors
                        else None,
                        rejected_records=rejected,
                        exit_code=code,
                        duration_seconds=round(time.monotonic() - start, 3),
                        status="FAILED"
                        if rejected or semgrep_errors
                        else "SKIPPED"
                        if empty_targets
                        else "FINDINGS"
                        if findings or policy_findings
                        else "SKIPPED"
                        if individual and all(x["score"] == -1 for x in individual)
                        else "PASS",
                        version=img,
                        detail=(
                            f"Partial parsing: {rejected} rejected records or targets. "
                            if rejected
                            else f"Partial analysis: {semgrep_errors} Semgrep diagnostic(s). "
                            if semgrep_errors
                            else "No manifest targets reported. "
                            if empty_targets
                            else ""
                        )
                        + "JSON SHA256 "
                        + raw_digest,
                    )
                )
            except (
                OSError,
                ValueError,
                TypeError,
                IndexError,
                KeyError,
                AttributeError,
                TimeoutError,
            ) as exc:
                if isinstance(exc, OutputLimit):
                    reason = "INVALID_OUTPUT"
                    kind = "OUTPUT_LIMIT_EXCEEDED"
                elif isinstance(exc, TimeoutError):
                    reason = "TIMEOUT"
                elif isinstance(exc, PermissionError):
                    reason = "PERMISSION_DENIED"
                r.checks.append(
                    Check(
                        name=a.name,
                        status="FAILED",
                        execution_status="FAILED",
                        version=img,
                        detail=detail or reason,
                        failure_reason=reason,
                        failure_kind=reason
                        if reason
                        in {
                            "TIMEOUT",
                            "DATABASE_UNAVAILABLE",
                            "UNSUPPORTED_MANIFEST",
                            "RESOURCE_LIMIT_EXCEEDED",
                        }
                        else kind,
                        exit_code=code,
                        duration_seconds=round(time.monotonic() - start, 3),
                        sanitized_stderr=ERR.get()[1],
                        suggested_remediation=REMEDY[reason],
                    )
                )
            finally:
                try:
                    cleanup, _ = await capture([*docker, "rm", "-f", name], 10)
                    receipt["cleanup_exit_code"] = cleanup
                except (OSError, TimeoutError, ValueError) as exc:
                    receipt["cleanup_error"] = type(exc).__name__
                check = next(
                    (item for item in reversed(r.checks) if item.name == a.name), None
                )
                if check is not None:
                    receipt["check"] = check.model_dump()
                    coverage[a.name] = file_coverage.receipt(check)

        semaphore = asyncio.Semaphore(c.scanner_parallelism)

        async def limited(adapter: Adapter) -> None:
            async with semaphore:
                await run(adapter)

        await asyncio.gather(*(limited(a) for a in active))


def activation(
    c: Config, name: str, enabled: bool, docker: str | None
) -> tuple[str, str]:
    if name in c.disabled_scanners:
        return "DISABLED", "Review disabled_scanners in trusted config."
    if not enabled:
        return "NOT_REQUESTED", "Use standard or deep for isolated scans."
    if name not in c.scanner_images:
        return (
            "NOT_CONFIGURED",
            "Use --official-scanners or configure a digest-pinned image.",
        )
    if not docker:
        return "NOT_INSTALLED", "Provide a trusted Docker CLI outside the target."
    return "ENABLED", ""


def trivy_db() -> Path:
    return trivy_refresh.database_path(trivy_refresh.selection())


def database_ready(name: str) -> bool:
    if name not in {"osv-scanner", "trivy"}:
        return True
    db = private_state() / "databases"
    if name == "trivy":
        try:
            trivy_refresh.snapshot(trivy_refresh.selection())
            return True
        except (OSError, ValueError):
            return False
    else:
        root = db / "osv"
        paths = [
            root / "manifest.json",
            *[
                root / "osv-scalibr" / eco / "all.zip"
                for eco in ("Go", "crates.io", "npm", "PyPI", "GitHub Actions")
            ],
        ]
    return all(p.resolve() == p and p.is_file() and p.stat().st_size for p in paths)


async def preflight(c: Config, name: str, docker: str | None) -> tuple[str, str]:
    status, reason = activation(c, name, True, docker)
    if status != "ENABLED" or not docker:
        return status, reason
    image = c.scanner_images[name]
    official = image == CATALOG[name]["image"]
    with tempfile.TemporaryDirectory() as directory:
        try:
            code, raw = await capture(
                [
                    docker,
                    "--config",
                    directory,
                    docker_host(),
                    "image",
                    "inspect",
                    "--format",
                    "{{.Os}} {{.Id}}",
                    image,
                ],
                6,
            )
            if code:
                failure = ERR.get()[0]
                if failure == "IMAGE_NOT_AVAILABLE":
                    return (
                        "IMAGE_NOT_FOUND",
                        "Prepare the exact pinned image separately.",
                    )
                return "EXECUTION_FAILED", (
                    failure or "Inspect failed"
                ) + ". Check Docker socket and permissions."
            if not raw.startswith(b"linux "):
                return "UNSUPPORTED_PLATFORM", "A Linux image is required."
            if not re.fullmatch(rb"linux sha256:[0-9a-f]{64}", raw.strip()):
                return "EXECUTION_FAILED", "Invalid image inspection response."
            if name in c.scanner_binaries:
                try:
                    stage_binary(c.scanner_binaries[name], Path(directory) / "scanner")
                except FileNotFoundError:
                    return "NOT_INSTALLED", "Provide the configured executable."
                except ValueError as exc:
                    if "Linux binary" in str(exc):
                        return "UNSUPPORTED_PLATFORM", "Use a Linux ELF binary."
                    if "digest mismatch" in str(exc):
                        return (
                            "VERSION_MISMATCH",
                            "Verify configured executable SHA256.",
                        )
                    return "EXECUTION_FAILED", "Review executable ownership and path."
            if official and name != "trivy" and not database_ready(name):
                return "DATABASE_MISSING", "Prepare the offline database separately."
            label = CATALOG[name]["version"] if official else "custom digest"
            reason = label + " image present"
            if name == "semgrep":
                try:
                    policy = provenance()
                except ValueError:
                    return "EXECUTION_FAILED", REMEDY["INVALID_POLICY"]
                reason += f" · {policy['rule_count']} local rules · policy {policy['version']}"
            if name in c.scanner_binaries:
                reason += " with verified ELF override"
            if official and name == "trivy":
                try:
                    selected = trivy_refresh.selection()
                    _, meta = await asyncio.to_thread(trivy_refresh.snapshot, selected)
                except FileNotFoundError:
                    return (
                        "DATABASE_MISSING",
                        "Prepare the offline database separately.",
                    )
                except (OSError, ValueError):
                    return "EXECUTION_FAILED", "Verify the trusted Trivy snapshot."
                if selected.get("status") == "FAILED":
                    reason += " · DATABASE_REFRESH_FAILED. Retry the trusted update."
                window = database_window(
                    meta["updated_at"], meta.get("next_update"), datetime.now(UTC)
                )
                if window == "UNKNOWN":
                    reason += " · DATABASE_FRESHNESS_UNKNOWN. Verify the update window."
                elif window == "UPDATE_OVERDUE":
                    reason += " · DATABASE_UPDATE_OVERDUE. Refresh separately."
            return "AVAILABLE", reason
        except (OSError, TimeoutError, ValueError):
            return "EXECUTION_FAILED", "Check local Docker access and private state."
