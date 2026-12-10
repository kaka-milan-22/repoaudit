"""Read local files by descriptor, or a bounded SHA-addressed GitHub ZIP in memory."""

import fnmatch
import hashlib
import io
import os
import re
import stat
import struct
import time
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

import httpx

MAX_FILES = 30_000
MAX_TEXT = 128 << 20
MAX_FILE = 1 << 20
MAX_ZIP = 128 << 20
MAX_EXPANDED = 512 << 20
PRIVATE = {
    ".git",
    ".hg",
    ".svn",
    ".ssh",
    ".aws",
    ".kube",
    ".docker",
    ".helm",
    ".config",
    ".gnupg",
    ".password-store",
    ".anb",
    ".azure",
    ".pulumi",
    ".databricks",
    ".snowflake",
    ".vercel",
    ".wrangler",
    ".fly",
    ".heroku",
    ".terraform.d",
    ".huggingface",
    "Keychains",
}
SECRET = (
    ".env",
    ".env.*",
    ".envrc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "kubeconfig*",
    "terraform.tfstate*",
    "secrets.y*ml",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "credentials*",
    ".cargo",
    ".gem",
)
URL = re.compile(
    r"https://github\.com/([A-Za-z0-9_-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
SHA = re.compile(r"[0-9a-f]{40}")


def excluded(parts: tuple[str, ...]) -> bool:
    return any(
        p.casefold() in {x.casefold() for x in PRIVATE}
        or any(fnmatch.fnmatchcase(p.lower(), g) for g in SECRET)
        for p in parts
    )


def safe_path(name: str) -> bool:
    return (
        bool(name)
        and len(name) < 1024
        and all(p not in ("", ".", "..") for p in name.split("/"))
        and not any(not c.isprintable() or c in "\\:" for c in name)
    )


@dataclass
class Snapshot:
    repository: str
    commit: str = ""
    kind: str = "upstream"
    files: dict[str, str] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, object] = field(default_factory=dict)
    size: int = 0
    count: int = 0
    deadline: float = field(default_factory=lambda: time.monotonic() + 180)

    def tick(self) -> None:
        self.count += 1
        if self.count > MAX_FILES or time.monotonic() > self.deadline:
            raise ValueError("inventory count or time limit exceeded")

    def add(self, name: str, data: bytes) -> None:
        if len(data) > MAX_FILE:
            self.skipped[name] = "oversize"
            return
        try:
            value = data.decode("utf8")
            if "\0" in value:
                raise ValueError
        except ValueError:
            self.skipped[name] = "binary or unsupported encoding"
            return
        self.size += len(data)
        if self.size > MAX_TEXT:
            raise ValueError("text budget exceeded")
        self.files[name] = value
        self.digests[name] = hashlib.sha256(data).hexdigest()


def git_object(kind: str, data: bytes) -> bytes:
    return hashlib.sha1(
        f"{kind} {len(data)}\0".encode() + data, usedforsecurity=False
    ).digest()


def snapshot_commit(files: dict[str, str]) -> str:
    trees: dict[str, list[tuple[str, bytes, bytes]]] = {"": []}
    for name, value in files.items():
        parent, _, leaf = name.rpartition("/")
        trees.setdefault(parent, []).append(
            (leaf, b"100644", git_object("blob", value.encode()))
        )
        while parent:
            parent = parent.rpartition("/")[0]
            trees.setdefault(parent, [])
    for path in sorted(trees, key=lambda p: p.count("/") + bool(p), reverse=True):
        entries = sorted(
            trees[path],
            key=lambda e: os.fsencode(e[0]) + (b"/" if e[1] == b"40000" else b""),
        )
        tree = git_object(
            "tree",
            b"".join(
                mode + b" " + os.fsencode(n) + b"\0" + h for n, mode, h in entries
            ),
        )
        if path:
            parent, _, leaf = path.rpartition("/")
            trees[parent].append((leaf, b"40000", tree))
    identity = b"RepoAudit <snapshot@example.invalid> 0 +0000\n"
    return git_object(
        "commit",
        b"tree "
        + tree.hex().encode()
        + b"\nauthor "
        + identity
        + b"committer "
        + identity
        + b"\nReviewed text snapshot\n",
    ).hex()


def local(path: Path, revision: str | None = None) -> Snapshot:
    path = path.absolute()
    if (
        path.resolve() != path
        or excluded(path.parts)
        or path == Path.home()
        or path == Path("/")
    ):
        raise ValueError(
            "choose a non-sensitive project directory without symlink components"
        )
    snap = Snapshot(str(path), kind="synthetic Git commit of reviewed text")

    def walk(fd: int, prefix: str) -> None:
        with os.scandir(fd) as entries:
            for entry in entries:
                snap.tick()
                name = prefix + entry.name
                if not safe_path(name):
                    raise ValueError("unsafe local path")
                if excluded((entry.name,)) or entry.name in {
                    ".venv",
                    "node_modules",
                    "target",
                    "__pycache__",
                }:
                    snap.skipped[name] = "excluded"
                    continue
                mode = entry.stat(follow_symlinks=False).st_mode
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                if stat.S_ISDIR(mode):
                    child = os.open(entry.name, flags | os.O_DIRECTORY, dir_fd=fd)
                    try:
                        walk(child, name + "/")
                    finally:
                        os.close(child)
                elif stat.S_ISREG(mode):
                    with os.fdopen(os.open(entry.name, flags, dir_fd=fd), "rb") as f:
                        info = os.fstat(f.fileno())
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            snap.skipped[name] = "non-regular or hard link"
                        elif info.st_size > MAX_FILE:
                            snap.skipped[name] = "oversize"
                        else:
                            snap.add(name, f.read(MAX_FILE + 1))
                else:
                    snap.skipped[name] = "symlink or special file"

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    try:
        try:
            gitdir = os.stat(".git", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            gitdir = None
        if gitdir:
            if not stat.S_ISDIR(gitdir.st_mode):
                raise ValueError("linked worktrees and gitfiles are unsupported")
            from .localgit import MissingRevision, committed

            try:
                return committed(fd, path, revision)
            except MissingRevision:
                if revision is not None:
                    raise
                snap.kind = "synthetic Git commit of reviewed text (unborn HEAD)"
        if revision:
            raise ValueError("local ref requires a Git root")
        walk(fd, "")
    finally:
        os.close(fd)
    snap.commit = snapshot_commit(snap.files)
    return snap


def bounded(client: httpx.Client, url: str, limit: int, deadline: float) -> bytes:
    with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
        response.raise_for_status()
        out = bytearray()
        for chunk in response.iter_raw(65536):
            if len(out) + len(chunk) > limit or time.monotonic() > deadline:
                raise ValueError("download size or timeout limit exceeded")
            out.extend(chunk)
        return bytes(out)


def unpack(snap: Snapshot, data: bytes, root: str) -> None:
    # Bound the central directory before ZipFile builds its in-memory object list.
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("invalid archive directory")
    disk, start_disk, count_disk, count, size, offset, comment = struct.unpack_from(
        "<4H2IH", data, end + 4
    )
    if (
        disk
        or start_disk
        or count != count_disk
        or count > MAX_FILES
        or size > 8 << 20
        or offset + size != end
        or end + 22 + comment != len(data)
    ):
        raise ValueError("unsupported or oversized archive directory")
    pos = offset
    for _ in range(count):
        if pos + 46 > end or data[pos : pos + 4] != b"PK\x01\x02":
            raise ValueError("invalid central directory entry")
        pos += 46 + sum(struct.unpack_from("<3H", data, pos + 28))
    if pos != end:
        raise ValueError("archive member count mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        if len(members) > MAX_FILES or sum(m.file_size for m in members) > MAX_EXPANDED:
            raise ValueError("archive limit exceeded")
        seen = set()
        for m in members:
            snap.tick()
            if not m.filename.startswith(root + "/"):
                raise ValueError("unexpected archive root")
            name = m.filename[len(root) + 1 :].removesuffix("/")
            if not name and m.is_dir():
                continue
            canonical = unicodedata.normalize("NFC", name).casefold()
            if not safe_path(name) or canonical in seen:
                raise ValueError("unsafe or duplicate archive path")
            seen.add(canonical)
            if m.is_dir():
                continue
            if excluded(tuple(name.split("/"))):
                snap.skipped[name] = "excluded"
            elif stat.S_IFMT(m.external_attr >> 16) not in {0, stat.S_IFREG}:
                snap.skipped[name] = "symlink or special file"
            elif m.file_size > MAX_FILE:
                snap.skipped[name] = "oversize"
            else:
                snap.add(name, archive.read(m))


def acquire(target: str, ref: str | None, offline: bool) -> Snapshot:
    import json

    match = URL.fullmatch(target)
    if not match:
        if "://" in target:
            raise ValueError("expected a local directory or HTTPS GitHub repository")
        return local(Path(target), ref)
    if offline or match[2] in {".", ".."}:
        raise ValueError("remote target not permitted")
    revision = ref or "HEAD"
    if not re.fullmatch(r"[a-zA-Z0-9_./-]{1,180}", revision) or ".." in revision.split(
        "/"
    ):
        raise ValueError("invalid ref")
    slug = f"{match[1]}/{match[2]}"
    snap = Snapshot("https://github.com/" + slug)
    api = "https://api.github.com/repos/" + slug
    with httpx.Client(trust_env=False, timeout=25, follow_redirects=False) as client:
        # The GitHub SHA media type avoids downloading commit patches.
        with client.stream(
            "GET",
            api + "/commits/" + quote(revision, safe=""),
            headers={"Accept": "application/vnd.github.sha"},
        ) as response:
            response.raise_for_status()
            sha = b"".join(_limited(response, 128)).decode().strip()
        if not SHA.fullmatch(sha):
            raise ValueError("invalid upstream revision")
        snap.commit = sha
        data = bounded(
            client,
            f"https://codeload.github.com/{slug}/zip/{sha}",
            MAX_ZIP,
            snap.deadline,
        )
        unpack(snap, data, match[2] + "-" + sha)
        try:
            meta = json.loads(bounded(client, api, 128 << 10, snap.deadline))
            snap.metadata.update(
                {
                    k: meta.get(k, "Unknown")
                    for k in ("created_at", "pushed_at", "archived", "default_branch")
                }
            )
        except (ValueError, httpx.HTTPError):
            pass
        from .metadata import github_metadata

        github_metadata(client, api, snap, ref)
    return snap


def _limited(response: httpx.Response, limit: int) -> list[bytes]:
    chunks = []
    n = 0
    for chunk in response.iter_bytes(1024):
        n += len(chunk)
        if n > limit:
            raise ValueError("unexpected revision response")
        chunks.append(chunk)
    return chunks
