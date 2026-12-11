"""Read committed local Git trees through an isolated, configuration-free object database."""

import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

from .acquisition import MAX_FILE, SHA, InventoryBudget, Snapshot, excluded, safe_path

FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def directory(fd: int, name: str) -> Iterator[int]:
    child = os.open(name, FLAGS, dir_fd=fd)
    try:
        yield child
    finally:
        os.close(child)


def read(fd: int, path: str, limit: int) -> bytes:
    parent, sep, name = path.partition("/")
    if sep:
        with directory(fd, parent) as child:
            return read(child, name, limit)
    with os.fdopen(
        os.open(parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_nlink != 1:
            raise ValueError("unsupported local Git object")
        result = stream.read(limit + 1)
        if len(result) > limit:
            raise ValueError("local Git size limit")
        return result


class MissingRevision(ValueError):
    """The requested ref is absent from loose and packed refs."""


def resolve(fd: int, revision: str | None) -> str:
    if revision and SHA.fullmatch(revision):
        return revision
    if not revision or revision == "HEAD":
        head = read(fd, "HEAD", 1024).decode().strip()
        if SHA.fullmatch(head):
            return head
        if not head.startswith("ref: refs/heads/"):
            raise ValueError("invalid HEAD")
        refs = [head[5:]]
    else:
        refs = ["refs/heads/" + revision, "refs/tags/" + revision]
    for name in refs:
        if not safe_path(name) or not re.fullmatch(r"[a-zA-Z0-9/._-]+", name):
            raise ValueError("invalid local ref")
        try:
            candidate = read(fd, name, 128).decode().strip()
        except FileNotFoundError:
            continue
        if SHA.fullmatch(candidate):
            return candidate
    try:
        packed = read(fd, "packed-refs", 2 << 20).decode().splitlines()
    except FileNotFoundError:
        packed = []
    for line in packed:
        sha, _, name = line.partition(" ")
        if name in refs and SHA.fullmatch(sha):
            return sha
    raise MissingRevision("local Git revision unavailable")


def committed(fd: int, path: Path, revision: str | None, text_budget: int) -> Snapshot:
    snap = Snapshot(
        str(path),
        kind="local Git commit (committed files only)",
        text_budget=text_budget,
    )
    with directory(fd, ".git") as gitfd, tempfile.TemporaryDirectory() as tmp:
        selected = resolve(gitfd, revision)
        bare = Path(tmp) / "repo.git"
        objects = bare / "objects"
        (objects / "pack").mkdir(parents=True)
        (bare / "refs").mkdir()
        (bare / "HEAD").write_text(selected + "\n")
        copied = 0
        with directory(gitfd, "objects") as original, os.scandir(original) as dirs:
            for d in dirs:
                snap.tick()
                if d.name != "pack" and not re.fullmatch("[0-9a-f]{2}", d.name):
                    continue
                dest = objects / d.name
                dest.mkdir(exist_ok=True)
                with directory(original, d.name) as sub, os.scandir(sub) as entries:
                    for entry in entries:
                        snap.tick()
                        pattern = (
                            r"pack-[0-9a-f]{40}\.(pack|idx)"
                            if d.name == "pack"
                            else r"[0-9a-f]{38}"
                        )
                        if re.fullmatch(pattern, entry.name):
                            blob = read(sub, entry.name, (256 << 20) - copied)
                            copied += len(blob)
                            (dest / entry.name).write_bytes(blob)
        cmd = [
            sys.executable,
            "-I",
            str(Path(__file__).with_name("_git_reader.py")),
            "--no-replace-objects",
            "--git-dir=" + str(bare),
        ]
        env = {
            "PATH": os.defpath,
            "HOME": tmp,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_TERMINAL_PROMPT": "0",
        }

        def git(*args: str) -> bytes:
            with tempfile.TemporaryFile() as stream:
                proc = subprocess.run(
                    [*cmd, *args],
                    check=False,
                    env=env,
                    cwd=tmp,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    timeout=30,
                )
                if proc.returncode or stream.tell() > 8 << 20:
                    raise ValueError("invalid or oversized Git object inventory")
                stream.seek(0)
                return stream.read()

        snap.commit = (
            git("rev-parse", "--verify", selected + "^{commit}").decode().strip()
        )
        rows = git("ls-tree", "-r", "-l", "-z", "--full-tree", snap.commit).split(
            b"\x00"
        )
        with subprocess.Popen(
            [*cmd, "cat-file", "--batch"],
            cwd=tmp,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            assert proc.stdin and proc.stdout
            try:
                for pos, row in enumerate(rows):
                    if not row:
                        continue
                    try:
                        snap.tick()
                    except InventoryBudget as exc:
                        snap.metadata["inventory_gap"] = {
                            "reason": str(exc),
                            "remaining_entries": len(rows) - pos - 1,
                        }
                        break
                    header, _, raw_name = row.partition(b"\t")
                    mode, kind, oid, size = header.split()
                    name = raw_name.decode("utf8")
                    if not safe_path(name):
                        raise ValueError("unsafe Git tree path")
                    if kind != b"blob" or mode not in {b"100644", b"100755"}:
                        snap.skipped[name] = "submodule, symlink or special file"
                    elif excluded(tuple(name.split("/"))):
                        snap.skipped[name] = "excluded"
                    elif int(size) > MAX_FILE:
                        snap.skipped[name] = "oversize"
                    else:
                        snap.add(
                            name, read_blob(proc.stdin, proc.stdout, oid, int(size))
                        )
            finally:
                proc.kill()
    return snap


def read_blob(writer: IO[bytes], reader: IO[bytes], oid: bytes, size: int) -> bytes:
    writer.write(oid + b"\n")
    writer.flush()
    if reader.readline(128).split() != [oid, b"blob", str(size).encode()]:
        raise ValueError("invalid Git blob")
    value = reader.read(size)
    if len(value) != size or reader.read(1) != b"\n":
        raise ValueError("truncated Git blob")
    return value
