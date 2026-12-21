"""Resolve literal npm install entries inside the acquired snapshot."""

import json
import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from .acquisition import Snapshot, safe_path
from .models import Report

HOOKS = (
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "preprepare",
    "prepare",
    "postprepare",
)
ALIAS = re.compile(r"npm\s+(?:run|run-script)\s+([\w:.-]+)")
ENTRY = re.compile(r"(?:node|sh|bash)\s+(?:\./)?([\w./-]+)")
LIMIT = 2048


def hook_offsets(text: str) -> list[int]:
    """Locate each string hook in the effective scripts object, last key wins."""
    if len(text) > 1 << 20:
        return []
    decoder = json.JSONDecoder()
    whitespace = re.compile(r"[ \t\r\n]*")

    def skip(pos: int) -> int:
        match = whitespace.match(text, pos)
        assert match
        return match.end()

    def members(pos: int) -> Iterator[tuple[str, int, int, object]]:
        cursor = skip(pos + 1)
        while cursor < len(text) and text[cursor] != "}":
            key, end = decoder.raw_decode(text, cursor)
            colon = skip(end)
            if text[colon : colon + 1] != ":":
                return
            start = skip(colon + 1)
            value, end = decoder.raw_decode(text, start)
            yield key, cursor, start, value
            end = skip(end)
            if text[end : end + 1] != ",":
                return
            cursor = skip(end + 1)

    try:
        top = skip(0)
        if text[top : top + 1] != "{" or not isinstance(json.loads(text), dict):
            return []
        offsets: dict[str, int] = {}
        for key, _, start, value in members(top):
            if key == "scripts":
                offsets.clear()
                if isinstance(value, dict):
                    for hook, pos, _, cmd in members(start):
                        if hook in HOOKS:
                            if isinstance(cmd, str):
                                offsets[hook] = pos
                            else:
                                offsets.pop(hook, None)
        return sorted(offsets.values())
    except (ValueError, RecursionError, TypeError):
        return []


def hook_offset(text: str) -> int | None:
    """Compatibility accessor for the first effective hook."""
    return next(iter(hook_offsets(text)), None)


def inspect_lifecycle(snapshot: Snapshot, report: Report) -> None:
    records: list[dict[str, object]] = []
    # A sink in a selected file is a review lead. Its function can be unreachable.
    sites: dict[str, set[int]] = {}
    for flow in report.flows:
        if flow.sink:
            sites.setdefault(flow.sink.file, set()).add(flow.sink.line)

    for manifest in snapshot.files:
        path = PurePosixPath(manifest)
        if path.name != "package.json":
            continue
        text = snapshot.files[manifest]
        if len(text) > 256 << 10:
            continue
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            continue
        scripts = data.get("scripts", {}) if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            continue
        binding = str(path.with_name("binding.gyp"))
        implicit = (
            binding in snapshot.files
            and data.get("gypfile") is not False
            and not any(scripts.get(h) for h in ("install", "preinstall"))
        )
        if implicit:
            scripts = {**scripts, "install": "node-gyp rebuild"}
        for hook in HOOKS:
            if hook not in scripts:
                continue
            pending: list[tuple[object, tuple[str, ...]]] = [(scripts[hook], (hook,))]
            while pending:
                command, chain = pending.pop()
                if len(records) >= LIMIT:
                    report.metadata["npm_lifecycle_truncated"] = True
                    report.metadata["npm_lifecycle"] = records
                    return
                row: dict[str, object] = {
                    "manifest": manifest,
                    "hook": hook,
                    "chain": list(chain),
                }
                records.append(row)
                if (
                    len(chain) >= 8
                    or chain[-1] in chain[:-1]
                    or not isinstance(command, str)
                    or len(command) > 2048
                ):
                    row["status"] = "UNRESOLVED"
                    continue
                command = command.strip()
                if command == "node-gyp rebuild" and binding in snapshot.files:
                    row.update(
                        status="BUILD_INPUT_SELECTED",
                        target=binding,
                        implicit=implicit and hook == "install",
                    )
                    continue
                alias = ALIAS.fullmatch(command)
                if alias and alias[1] in scripts:
                    row["status"] = "SCRIPT_REFERENCE"
                    for script in reversed(
                        ("pre" + alias[1], alias[1], "post" + alias[1])
                    ):
                        if script in scripts:
                            pending.append((scripts[script], (*chain, script)))
                    continue
                entry = ENTRY.fullmatch(command)
                if not entry or not safe_path(entry[1]):
                    row["status"] = "UNRESOLVED"
                    continue
                target = str(path.parent / entry[1])
                row.update(
                    target=target,
                    status="FILE_SELECTED"
                    if target in snapshot.files
                    else "FILE_ABSENT",
                )
                if target not in snapshot.files:
                    continue
                row["sink_lines_in_file"] = sorted(sites.get(target, ()))[:64]
                if command.split()[0] in {"bash", "sh"}:
                    body = snapshot.files[target]
                    if len(body) <= 8192:
                        lines = [
                            line.strip()
                            for line in body.splitlines()
                            if line.strip() and not line.lstrip().startswith("#")
                        ]
                        if len(lines) == 1:
                            pending.append((lines[0], (*chain, target)))
    report.metadata["npm_lifecycle"] = records
