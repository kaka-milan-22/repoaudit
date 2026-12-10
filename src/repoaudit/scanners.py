"""Run explicit digest-pinned scanner images against a disposable text-only projection."""

import asyncio
import hashlib
import json
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .acquisition import Snapshot
from .advisories import observations
from .analysis import evidence
from .config import Config, PinnedBinary, private_state
from .models import Category, Check, Finding, Report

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
    name: str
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


def parse(a: Adapter, obj: Any) -> list[tuple[str, int, str]]:
    if isinstance(obj, dict) and obj.get("version") == "2.1.0":
        rows = []
        runs = obj["runs"]
        if not isinstance(runs, list) or not runs:
            raise ValueError("missing SARIF runs")
        for run in runs:
            if any(
                not inv.get("executionSuccessful", True)
                for inv in run.get("invocations", [])
            ):
                raise ValueError("incomplete SARIF run")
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
        if obj["errors"]:
            raise ValueError
        return [(x["path"], x["start"]["line"], x["check_id"]) for x in obj["results"]]
    if a.format == "trivy":
        if obj.get("SchemaVersion") != 2:
            raise ValueError
        return [
            (x["Target"], 1, v["VulnerabilityID"])
            for x in obj["Results"]
            for v in x.get("Vulnerabilities", [])
        ]
    if a.format == "osv":
        return [
            (x["source"]["path"], 1, v["id"])
            for x in obj["results"]
            for p in x["packages"]
            for v in p.get("vulnerabilities", [])
        ]
    if a.format == "scorecard":
        checks = obj["checks"]
        if not checks or any(
            not isinstance(x["score"], int) or not 0 <= x["score"] <= 10 for x in checks
        ):
            raise ValueError("inconclusive Scorecard check")
        return []
    if not isinstance(obj["artifacts"], list):
        raise TypeError
    return []


async def capture(args: list[str], timeout: int) -> tuple[int, bytes]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd="/",
        env={"PATH": os.defpath, "HOME": "/nonexistent"},
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        async with asyncio.timeout(timeout):
            assert proc.stdout
            data = bytearray()
            while chunk := await proc.stdout.read(65536):
                data.extend(chunk)
                if len(data) > 8 << 20:
                    raise ValueError("scanner output budget exceeded")
            return await proc.wait(), bytes(data)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()


async def scanners(s: Snapshot, r: Report, c: Config, enabled: bool) -> None:
    active = []
    for a in ADAPTERS:
        if not enabled or a.name in c.disabled_scanners:
            r.checks.append(
                Check(
                    name=a.name,
                    status="SKIPPED",
                    detail="disabled by level or configuration",
                )
            )
        elif not c.scanner_images.get(a.name) or not shutil.which("docker"):
            r.checks.append(
                Check(
                    name=a.name,
                    status="NOT_AVAILABLE",
                    detail="requires locally available trusted scanner image and Docker",
                )
            )
        else:
            active.append(a)
    if not active:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "scan"
        policy = root / "policy"
        source.mkdir()
        policy.mkdir()
        (policy / "semgrep.yaml").write_text(
            "rules:\n- id: dynamic-evaluation\n  languages: [python]\n  message: Dynamic evaluation\n  severity: WARNING\n  pattern: eval(...)\n"
        )
        for n, v in s.files.items():
            p = Path(n)
            if (
                p.name.startswith(".")
                or any(x.startswith(".") and x != ".github" for x in p.parts)
                or p.name.lower().startswith(
                    ("semgrep", "trivy", "gitleaks", "osv-scanner", "syft")
                )
            ):
                continue
            dest = source / p
            try:
                dest.parent.mkdir(exist_ok=True, parents=True)
                with dest.open("x", encoding="utf8") as output:
                    output.write(v)
            except OSError:
                r.checks.extend(
                    Check(
                        name=a.name,
                        status="FAILED",
                        detail="ambiguous or unavailable projection path",
                    )
                    for a in active
                )
                return

        docker = [
            shutil.which("docker") or "docker",
            "--host=unix:///var/run/docker.sock",
            "--config",
            str(policy),
        ]

        async def run(a: Adapter) -> None:
            name = "repoaudit-" + uuid.uuid4().hex
            img = c.scanner_images[a.name]
            try:
                options = []
                args = list(a.args)
                if img == CATALOG[a.name]["image"]:
                    if a.name == "osv-scanner":
                        db = private_state() / "databases" / "osv"
                        manifest = db / "manifest.json"
                        if (
                            db.resolve() != db
                            or manifest.is_symlink()
                            or not manifest.is_file()
                        ):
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
                    if a.name == "trivy":
                        database = (
                            private_state()
                            / "databases"
                            / CATALOG["trivy"]["database"].split(":")[-1]
                            / "db"
                        )
                        if (
                            not database.is_dir()
                            or database.resolve() != database
                            or any(
                                (database / n).is_symlink()
                                for n in ("trivy.db", "metadata.json")
                            )
                        ):
                            raise ValueError("missing trusted database")
                        options += ["-v", str(database) + ":/cache/db:ro"]
                        args[1:1] = ["--cache-dir", "/cache"]
                        r.metadata["trivy_database"] = {
                            "artifact": CATALOG["trivy"]["database"],
                            "updated_at": json.loads(
                                (database / "metadata.json").read_text()
                            )["UpdatedAt"],
                        }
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
                code, out = await capture(cmd, c.timeout)
                if code != 0 and not (a.format == "osv" and code == 1):
                    raise ValueError
                obj = json.loads(out)
                rows = parse(a, obj)
                if code and not rows:
                    raise ValueError("scanner error without evidence")
                advisory_map = (
                    observations(a.name, obj)
                    if not (isinstance(obj, dict) and obj.get("version") == "2.1.0")
                    else {}
                )
                findings = []
                for path, line, rule in dict.fromkeys(rows):
                    path = path.removeprefix("/scan/").removeprefix("./")
                    if (
                        path not in s.files
                        or not isinstance(line, int)
                        or line < 1
                        or not isinstance(rule, str)
                        or len(rule) > 200
                    ):
                        raise ValueError
                    content = s.files[path].split("\n")[line - 1].rstrip("\r")
                    ev = evidence(path, line, content, rule)
                    records = advisory_map.get((path, rule), [])
                    if records:
                        for record in records:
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
                policy_findings = False
                if a.format == "scorecard":
                    r.metadata["scorecard_file_checks"] = {
                        x["name"]: x["score"] for x in obj["checks"]
                    }
                    policy_findings = any(x["score"] < 10 for x in obj["checks"])
                if a.format == "syft":
                    r.changes["dependencies"] = sorted(
                        set(r.changes["dependencies"])
                        | {f"{p['name']}@{p['version']}" for p in obj["artifacts"]}
                    )
                r.findings.extend(findings)
                r.checks.append(
                    Check(
                        name=a.name,
                        status="FINDINGS" if findings or policy_findings else "PASS",
                        version=img,
                        detail="JSON SHA256 " + hashlib.sha256(out).hexdigest(),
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
            ):
                r.checks.append(
                    Check(
                        name=a.name,
                        status="FAILED",
                        version=img,
                        detail="timeout, unavailable database/image, invalid output or scanner failure",
                    )
                )
            finally:
                try:
                    await capture([*docker, "rm", "-f", name], 10)
                except (OSError, TimeoutError, ValueError):
                    pass

        await asyncio.gather(*(run(a) for a in active))
