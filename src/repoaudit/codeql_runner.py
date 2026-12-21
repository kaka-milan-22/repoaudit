"""Run the local CodeQL bundle on a source-only projection of the snapshot."""

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO

import yaml

from .acquisition import Snapshot, excluded, external_tool, safe_path
from .codeql_sarif import import_codeql
from .models import Check, Report

PACK = "codeql/javascript-queries"
PACK_VERSION = "2.5.2"
SUITE = "codeql-suites/javascript-code-scanning.qls"
EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}


def tool_path() -> str:
    return os.pathsep.join(p for p in os.get_exec_path() if os.path.isabs(p))


def command(
    args: list[str],
    root: Path,
    timeout: int,
    output: BinaryIO | int,
    *,
    node_dir: Path | None = None,
) -> int:
    # Use absolute search directories only. Never resolve tools against the projection.
    bundle = Path(args[0]).resolve().parent
    if sys.platform == "darwin":
        ancestors = {str(p) for path in (root, bundle) for p in path.parents}
        directories = " ".join(
            "(literal " + json.dumps(p) + ")" for p in sorted(ancestors)
        )
        profile = (
            Path(__file__).with_name("codeql.sb").read_text()
            + f"\n(allow file-read-data {directories})"
        )
        if node_dir is not None:
            profile += (
                "\n(allow file-read-data (literal "
                + json.dumps(str(node_dir))
                + ") (literal "
                + json.dumps(str(node_dir / "node"))
                + "))"
            )
        args = [
            "/usr/bin/sandbox-exec",
            "-D",
            f"BUNDLE={bundle}",
            "-D",
            f"WORK={root}",
            "-D",
            f"SOURCE={root / 'source'}",
            "-p",
            profile,
            *args,
        ]
    elif sys.platform.startswith("linux") and Path("/usr/bin/bwrap").is_file():
        args = [
            "/usr/bin/bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            *[
                part
                for name in ("/bin", "/sbin", "/lib", "/lib64")
                if Path(name).exists()
                for part in ("--ro-bind", name, name)
            ],
            *(
                ["--tmpfs", "/usr/local", "--remount-ro", "/usr/local"]
                if Path("/usr/local").is_dir()
                else []
            ),
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            str(bundle),
            str(bundle),
            "--bind",
            str(root),
            str(root),
            *(
                ["--ro-bind", str(root / "source"), str(root / "source")]
                if (root / "source").is_dir()
                else []
            ),
            *(["--ro-bind", str(node_dir), str(node_dir)] if node_dir else []),
            "--chdir",
            str(root),
            "--",
            *args,
        ]
    else:
        raise ValueError("native CodeQL requires a supported process sandbox")
    with subprocess.Popen(
        args,
        cwd=root,
        env={
            "PATH": (str(node_dir) + os.pathsep if node_dir else "") + os.defpath,
            "HOME": str(root),
            "TMPDIR": str(root),
            "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={root}",
        },
        stdin=subprocess.DEVNULL,
        stdout=output,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as proc:
        try:
            return proc.wait(timeout=timeout)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)


def run_codeql(snapshot: Snapshot, report: Report, timeout: int) -> None:
    cli = external_tool(shutil.which("codeql", path=tool_path()), snapshot.repository)
    check = Check(
        name="CodeQL",
        status="FAILED",
        detail=f"{PACK}@{PACK_VERSION} · {SUITE} · threat model default",
    )
    report.checks.append(check)
    stages: dict[str, int | None] = {}
    eligible: list[str] = []
    omitted: dict[str, str] = {}
    projection: dict[str, object] = {
        "eligible": eligible,
        "excluded": omitted,
        "not_applicable": "Other inventory paths are outside JS/TS scope.",
        "delivery": "NOT_SENT",
        "internal_coverage": "UNKNOWN",
        "limitation": "The native extractor does not return a complete per-file analysis receipt.",
    }
    report.metadata["codeql_execution"] = {
        "source_projection": projection,
        "stage_exit_codes": stages,
        "query_pack": PACK,
        "pack_version": PACK_VERSION,
        "suite": SUITE,
        "threat_model": "default",
        "build_mode": "none",
    }
    start = monotonic()
    stage = "CLI"
    try:
        for name in sorted(snapshot.files):
            path = Path(name)
            if path.suffix.lower() not in EXTENSIONS:
                continue
            if not safe_path(name) or excluded(path.parts):
                omitted[name] = "private or unsafe path"
            elif {"node_modules", "bower_components"}.intersection(
                p.casefold() for p in path.parts[:-1]
            ):
                omitted[name] = "dependency directory outside JS/TS source projection"
            else:
                eligible.append(name)
        if not eligible:
            check.status = "SKIPPED"
            check.execution_status = (
                "SOURCE_OMITTED"
                if omitted
                or any(
                    Path(name).suffix.lower() in EXTENSIONS for name in snapshot.skipped
                )
                else "NO_ELIGIBLE_SOURCE"
            )
            check.detail += " · no eligible JS/TS in reviewed text"
            return
        if not cli:
            check.status = "NOT_AVAILABLE"
            check.failure_kind = "CLI_MISSING"
            return
        binary = Path(cli).resolve()
        with ExitStack() as stack:
            tmp = stack.enter_context(TemporaryDirectory(prefix="repoaudit-codeql-"))
            root = Path(tmp).resolve()
            with (root / "version.json").open("w+b") as output:
                check.exit_code = command(
                    [str(binary), "version", "--format=json"], root, timeout, output
                )
                stages["version"] = check.exit_code
                if check.exit_code != 0:
                    check.failure_kind = (
                        "EXECUTION_UNKNOWN" if check.exit_code is None else "CLI_FAILED"
                    )
                    return
                output.seek(0)
                version = json.loads(output.read(65536))["version"]
                if (
                    not isinstance(version, str)
                    or not version.isprintable()
                    or len(version) > 128
                ):
                    raise ValueError("invalid version")
                check.version = version
            check.detail += f" · CLI {version}"
            stage = "QUERY_PACK"
            pack = binary.parent / "qlpacks" / PACK / PACK_VERSION
            suite = pack / SUITE
            manifest = pack / "qlpack.yml"
            if not suite.is_file() or not manifest.is_file():
                check.status = "NOT_AVAILABLE"
                check.failure_kind = "QUERY_PACK_MISSING"
                return
            descriptor = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            if not isinstance(descriptor, dict) or (
                descriptor.get("name"),
                descriptor.get("version"),
            ) != (PACK, PACK_VERSION):
                check.status = "NOT_AVAILABLE"
                check.failure_kind = "QUERY_PACK_MISMATCH"
                return
            stage = "DATABASE_CREATE"
            source = root / "source"
            source.mkdir()
            for name in eligible:
                dest = source / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("x", encoding="utf-8", newline="") as file:
                    file.write(snapshot.files[name])
            # Stage only the external executable in a separate read-only sandbox
            # location. Never inherit a host bin directory or NODE_OPTIONS.
            node_options: dict[str, Path] = {}
            if any(
                Path(n).suffix.lower() in {".ts", ".tsx", ".mts", ".cts"}
                for n in eligible
            ):
                node = external_tool(
                    shutil.which("node", path=tool_path()), snapshot.repository
                )
                if node:
                    node_dir = Path(
                        stack.enter_context(
                            TemporaryDirectory(prefix="repoaudit-node-")
                        )
                    ).resolve()
                    shutil.copyfile(node, node_dir / "node")
                    (node_dir / "node").chmod(0o500)
                    node_options["node_dir"] = node_dir
            db = str(root / "db")
            sarif = root / "results.sarif"
            projection["delivery"] = "UNKNOWN"
            check.exit_code = command(
                [
                    str(binary),
                    "database",
                    "create",
                    db,
                    "--language=javascript-typescript",
                    "--build-mode=none",
                    f"--source-root={source}",
                    "--threads=1",
                ],
                root,
                timeout,
                subprocess.DEVNULL,
                **node_options,
            )
            stages["database_create"] = check.exit_code
            if check.exit_code == 32:
                check.failure_reason = "NO_SOURCE_EXTRACTED"
            if check.exit_code != 0:
                check.failure_kind = (
                    "EXECUTION_UNKNOWN"
                    if check.exit_code is None
                    else "DATABASE_CREATE_FAILED"
                )
                return
            projection["delivery"] = "CONFIRMED"
            stage = "ANALYSIS"
            if os.path.lexists(sarif):
                check.failure_kind = "STALE_RESULT"
                return
            check.exit_code = command(
                [
                    str(binary),
                    "database",
                    "analyze",
                    db,
                    str(suite),
                    "--format=sarifv2.1.0",
                    f"--output={sarif}",
                    "--no-download",
                    "--threat-model=default",
                    "--threads=1",
                ],
                root,
                timeout,
                subprocess.DEVNULL,
            )
            stages["database_analyze"] = check.exit_code
            if check.exit_code != 0:
                check.failure_kind = (
                    "EXECUTION_UNKNOWN"
                    if check.exit_code is None
                    else "ANALYSIS_FAILED"
                )
                if os.path.lexists(sarif):
                    import_codeql(sarif, snapshot, report, local_success=False)
                return
            receipt = import_codeql(sarif, snapshot, report, local_success=True)
            imported = report.checks[-1]
            if imported.status == "FAILED":
                check.failure_kind = imported.failure_kind
                check.failure_reason = imported.failure_reason
                return
            check.status = "FINDINGS" if receipt["records"] else "PASS"
            check.execution_status = (
                "SUCCESS" if receipt["records"] else "SUCCESS_EMPTY"
            )
    except (KeyboardInterrupt, asyncio.CancelledError):
        check.failure_kind = "CANCELLED"
        check.exit_code = None
    except (subprocess.TimeoutExpired, TimeoutError):
        check.failure_kind = "TIMEOUT"
        check.exit_code = None
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        check.failure_kind = stage + "_FAILED"
        check.failure_reason = type(exc).__name__
    finally:
        if check.failure_kind:
            if check.status != "NOT_AVAILABLE":
                check.status = "FAILED"
            if check.exit_code in {-signal.SIGINT, -signal.SIGTERM}:
                check.failure_kind = "CANCELLED"
            check.execution_status = stage

        check.duration_seconds = round(monotonic() - start, 3)
        projection["status"] = (
            "UNKNOWN" if check.status in {"PASS", "FINDINGS"} else check.outcome
        )
