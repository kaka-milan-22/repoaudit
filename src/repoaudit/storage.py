import hashlib
import json
import os
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager

from .acquisition import Snapshot
from .analysis import RULE_VERSION
from .config import private_state
from .models import Report


def connect() -> sqlite3.Connection:
    root = private_state()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / "audits.sqlite3"
    fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise ValueError("untrusted history file")
    finally:
        os.close(fd)
    db = sqlite3.connect(path)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute(
        "CREATE TABLE IF NOT EXISTS audits (timestamp TEXT, repository TEXT, revision TEXT, cache_key TEXT, status TEXT, findings INTEGER)"
    )
    return db


def record(r: Report) -> None:
    identity = [
        r.repository,
        r.commit_sha,
        r.configuration,
        [(c.name, c.version, c.status) for c in r.checks],
        r.skipped_files,
    ]
    cache_key = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode()
    ).hexdigest()
    with closing(connect()) as db, db:
        db.execute(
            "INSERT INTO audits VALUES (?,?,?,?,?,?)",
            (
                r.timestamp.isoformat(),
                r.repository,
                r.commit_sha,
                cache_key,
                r.status,
                len(r.findings),
            ),
        )


def history() -> list[tuple[str, ...]]:
    with closing(connect()) as db:
        return db.execute(
            "SELECT timestamp,repository,revision,status,findings FROM audits ORDER BY rowid DESC LIMIT 100"
        ).fetchall()


@contextmanager
def rule_cache(
    s: Snapshot, settings: dict[str, object]
) -> Iterator[dict[str, list[tuple[str, int]]]]:
    """Cache offsets only, within one exact revision, ruleset, engine and configuration."""
    scope = [s.repository, s.commit, settings, sys.version_info[:3], RULE_VERSION]
    namespace = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
    with closing(connect()) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS rule_cache (scope TEXT, file_key TEXT, offsets TEXT, PRIMARY KEY(scope,file_key))"
        )
        saved: dict[str, list[tuple[str, int]]] = {}
        for key, raw in db.execute(
            "SELECT file_key,offsets FROM rule_cache WHERE scope=? AND length(offsets)<65536 LIMIT 30000",
            (namespace,),
        ):
            try:
                pairs = json.loads(raw)
                if (
                    isinstance(pairs, list)
                    and len(pairs) < 128
                    and all(
                        isinstance(x, list)
                        and len(x) == 2
                        and isinstance(x[0], str)
                        and isinstance(x[1], int)
                        for x in pairs
                    )
                ):
                    saved[key] = [(x[0], x[1]) for x in pairs]
            except (ValueError, RecursionError):
                continue
        known = set(saved)
        yield saved
        db.executemany(
            "INSERT OR IGNORE INTO rule_cache VALUES (?,?,?)",
            ((namespace, k, json.dumps(saved[k])) for k in saved.keys() - known),
        )


def response_cache(
    key: str, ttl: int, annotation: dict[str, str] | None = None
) -> dict[str, str] | None:
    import time

    if ttl <= 0:
        return None
    now = int(time.time())
    with closing(connect()) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS semantic_cache (key TEXT PRIMARY KEY,created INTEGER,annotation TEXT)"
        )
        if annotation is not None:
            db.execute(
                "INSERT OR REPLACE INTO semantic_cache VALUES (?,?,?)",
                (key, now, json.dumps(annotation)),
            )
            return None
        row = db.execute(
            "SELECT annotation FROM semantic_cache WHERE key=? AND created>?",
            (key, now - ttl),
        ).fetchone()
        return {str(k): str(v) for k, v in json.loads(row[0]).items()} if row else None
