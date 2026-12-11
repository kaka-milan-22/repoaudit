"""Native release check. Read pinned Git objects and exercise the production sandbox."""

import csv
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from repoaudit import codeql_runner as runner
from repoaudit.acquisition import local
from repoaudit.models import Report

TARGETS = {
    "axios/axios": "26fd9fd43a0c8690341a4254abcd60649c27e9c2",
    "evanw/esbuild": "f6058f8364fe7ab91ca57a83e02577ed74c9cae4",
}

# Runs trusted Python in the exact namespace used for TypeScript extraction.
PROBE = """
import os, pathlib, socket, sys
hidden, port, staged = sys.argv[1:]
assert not os.path.exists(hidden)
assert "REPOAUDIT_CREDENTIAL_CANARY" not in os.environ
assert socket.socket().connect_ex(("127.0.0.1", int(port))) != 0
p = pathlib.Path(staged)
assert [x.name for x in p.iterdir()] == ["node"]
assert not os.access(p, os.W_OK) and not os.access(p / "node", os.W_OK)
assert not os.access(pathlib.Path.cwd() / "source", os.W_OK)
"""


def validate(repository: str, sha: str, work: Path) -> dict:
    checkout = work / repository.split("/")[-1]
    git = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-C", str(checkout)]
    checkout.mkdir()
    subprocess.run([*git, "init", "-q", "--template="], check=True)
    subprocess.run(
        [*git, "fetch", "-q", "--depth=1", f"https://github.com/{repository}.git", sha],
        check=True,
    )
    snap = local(checkout, sha)
    assert snap.commit == sha
    report = Report(
        repository=repository, commit_sha=sha, revision_kind="Git", configuration={}
    )
    native = subprocess.Popen
    canary = work / "synthetic-host-credential"
    canary.touch(mode=0o600, exist_ok=True)
    observations = {}
    cli = shutil.which("codeql")
    assert cli is not None
    pack = Path(cli).resolve().parent / "qlpacks" / runner.PACK / runner.PACK_VERSION
    command = runner.command
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()

        def observed(args, **kwargs):
            assert args[0] == "/usr/bin/bwrap"
            boundary = args.index("--")
            if "create" in args[boundary:] and "--build-mode=none" in args:
                root = Path(kwargs["cwd"])
                files = [p for p in (root / "source").rglob("*") if p.is_file()]
                assert files and all(
                    p.suffix.lower() in runner.EXTENSIONS and not os.access(p, os.X_OK)
                    for p in files
                )
                staged = kwargs["env"]["PATH"].split(os.pathsep)[0]
                probe = [
                    *args[: boundary + 1],
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    PROBE,
                    str(canary),
                    str(listener.getsockname()[1]),
                    staged,
                ]
                with native(probe, **kwargs) as proc:
                    assert proc.wait(timeout=15) == 0
                observations["staged_node"] = staged + "/node"
                args = [
                    *args[: boundary + 1],
                    "/usr/bin/strace",
                    "-f",
                    "-qq",
                    "-s",
                    "4096",
                    "-e",
                    "trace=execve,execveat",
                    "-o",
                    str(root / "exec.trace"),
                    *args[boundary + 1 :],
                ]
                observations.update(
                    isolation_probe="passed", projected_files=len(files)
                )
            return native(args, **kwargs)

        def inspect(args, root, timeout, output, **kwargs):
            result = command(args, root, timeout, output, **kwargs)
            if args[1:3] == ["database", "create"] and result == 0:
                trace = (root / "exec.trace").read_text()
                execs = [
                    line
                    for line in trace.splitlines()
                    if "execve(" in line and line.endswith("= 0")
                ]
                staged = observations.pop("staged_node")
                assert any(f'execve("{staged}"' in line for line in execs)
                forbidden = {
                    "npm",
                    "npx",
                    "pnpm",
                    "yarn",
                    "make",
                    "cmake",
                    "go",
                    "cargo",
                }
                for line in execs:
                    name = line.split('execve("', 1)[1].split('"', 1)[0]
                    assert Path(name).name not in forbidden and not name.startswith(
                        str(root / "source")
                    )
                    if Path(name).name in {"node", "sh", "bash", "python", "python3"}:
                        assert not re.search(
                            re.escape(str(root / "source"))
                            + r'/[^"]+\.(js|ts|mjs|sh|py)"',
                            line,
                        )
                observations["traced_exec_calls"] = len(execs)
                observations["staged_node_executed"] = True
            if args[1:3] != ["database", "analyze"] or result:
                return result
            # Independent read-only query after the original suite completed.
            # Use its installed pack context for dependency resolution.
            with tempfile.NamedTemporaryFile(mode="w", suffix=".ql", dir=pack) as query:
                query.write(
                    'import javascript\nfrom File f where exists(Expr e | e.getFile() = f) and (f.getExtension() = "ts" or f.getExtension() = "tsx") select f.getRelativePath()\n'
                )
                query.flush()
                bqrs = str(root / "ts.bqrs")
                assert (
                    command(
                        [
                            args[0],
                            "query",
                            "run",
                            query.name,
                            "--database=" + str(root / "db"),
                            "--output=" + bqrs,
                            "--threads=1",
                        ],
                        root,
                        timeout,
                        subprocess.DEVNULL,
                    )
                    == 0
                )
                with (root / "ts.csv").open("w+b") as rows:
                    assert (
                        command(
                            [args[0], "bqrs", "decode", "--format=csv", bqrs],
                            root,
                            timeout,
                            rows,
                        )
                        == 0
                    )
                    rows.seek(0)

                    paths = {
                        row[0]
                        for row in list(csv.reader(io.StringIO(rows.read().decode())))[
                            1:
                        ]
                    }
                assert paths and all(path in snap.files for path in paths)
                observations["typescript_files_with_expressions"] = len(paths)
            return result

        with (
            patch.dict(os.environ, {"REPOAUDIT_CREDENTIAL_CANARY": "synthetic"}),
            patch.object(runner.subprocess, "Popen", observed),
            patch.object(runner, "command", inspect),
        ):
            runner.run_codeql(snap, report, 180)
    stages = report.metadata["codeql_execution"]
    assert stages["stage_exit_codes"] == {
        "version": 0,
        "database_create": 0,
        "database_analyze": 0,
    }, report.checks
    receipt = report.metadata["codeql_sarif"]
    assert receipt["status"] == "IMPORTED" and receipt["imported"] > 0
    return dict(
        repository=repository,
        commit=sha,
        execution=stages,
        sarif=receipt,
        **observations,
    )


if __name__ == "__main__":
    assert (
        sys.platform == "linux" and platform.machine() == "x86_64" and os.getuid() != 0
    )
    with tempfile.TemporaryDirectory() as tmp:
        for repository, sha in TARGETS.items():
            result = validate(repository, sha, Path(tmp))
            print(
                "REPOAUDIT_LINUX_RECEIPT " + json.dumps(result, sort_keys=True),
                flush=True,
            )
