"""Recheck intact subexpressions after a grammar error, never replace the original scan."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from .language_ir import parser
from .projection import Projection
from .semgrep_policy import rule_info


def fragments(
    files: Mapping[str, str], paths: list[str], regions: list[dict[str, int]]
) -> tuple[dict[str, str], dict[tuple[str, int], tuple[int, int]]]:
    """Preserve UTF-8 offsets, verify syntax in isolation and bound extra parser work."""
    bounds: dict[tuple[str, int], tuple[int, int]] = {}
    projected: dict[str, str] = {}
    total = 0
    for index in dict.fromkeys(r["file_index"] for r in regions):
        name = paths[index]
        ext = Path(name).suffix
        if ext not in {".go", ".ts", ".tsx"}:
            continue
        data = files[name].encode()
        total += len(data)
        if total > 2 << 20:
            break
        if len(data) > 512 << 10:
            continue
        tree = parser(ext).parse(data)
        go = ext == ".go"
        lines: dict[int, bytes] = {}
        original = data.split(b"\n")
        for reg in regions:
            if reg["file_index"] != index or len(bounds) + len(lines) >= 128:
                continue
            row = reg["start_line"] - 1
            col = reg["start_col"] - 1
            if row in lines or row >= len(original) or row > 20000 or (go and not row):
                continue
            node = tree.root_node.descendant_for_point_range((row, col), (row, col))
            while node and node.type != ("literal_value" if go else "decorator"):
                if node.type in {
                    "comment",
                    "raw_string_literal",
                    "interpreted_string_literal",
                    "string",
                    "template_string",
                }:
                    node = None
                    break
                node = node.parent
            if not node or len(original[row]) > 8192:
                continue
            if go:
                # The parser can place the closing parenthesis outside the
                # keyed element. Verify a whole field line inside the literal.
                field = re.fullmatch(
                    rb"\s*[a-zA-Z_]\w*:\s*new(\(.+\)),\s*", original[row]
                )
                if not field:
                    continue
                start, end = field.span(1)
                # Require a real keyed element at the field name even when
                # a damaged closing delimiter belongs to a sibling ERROR.
                key_col = len(original[row]) - len(original[row].lstrip())
                key = node.descendant_for_point_range((row, key_col), (row, key_col))
                while key and key.type in {"identifier", "literal_element"}:
                    key = key.parent
                if not key or key.type != "keyed_element" or key.parent != node:
                    continue
            else:
                if (
                    node.start_point.row != row
                    or node.end_point.row != row
                    or not (node.text or b"").startswith(b"@(")
                ):
                    continue
                start = node.start_point.column + 1
                end = node.end_point.column
            expr = original[row][start:end]
            if not start <= col < end or not expr.endswith(b")") or len(expr) > 4096:
                continue
            padding = b"_ =" if go else b""
            lines[row] = padding.ljust(start) + expr + b";"
        if not lines:
            continue
        view = b"\n".join(lines.get(i, b"") for i in range(max(lines) + 1))
        if go:
            view = b"package recovery; func review(){" + view + b"\n}"
        if parser(ext).parse(view).root_node.has_error:
            continue
        projected[name] = view.decode()
        for i, line in lines.items():
            # Restrict hits to original bytes. Never score the synthetic Go wrapper.
            bounds[name, i + 1] = (line.index(b"(") + 1, len(line))
    return projected, bounds


async def supplemental(
    *,
    capture: Callable[[list[str], int], Awaitable[tuple[int, bytes]]],
    cmd: list[str],
    docker: list[str],
    source: Path,
    files: Mapping[str, str],
    paths: list[str],
    regions: list[dict[str, int]],
    receipt: dict[str, object],
    deadline: float,
    version: str,
) -> dict[tuple[str, int, str, int], dict[str, Any]]:
    """One disposable, bounded pass with the same image, flags, policy and remaining budget."""
    name = "repoaudit-" + uuid.uuid4().hex
    started = False
    try:
        view, bounds = fragments(files, paths, regions)
        if not view:
            receipt["status"] = "NO_VALID_FRAGMENT"
            return {}
        indices = {path: i for i, path in enumerate(paths)}
        receipt["fragments"] = [
            {"file_index": indices[p], "line": line, "start_col": a, "end_col": b}
            for (p, line), (a, b) in bounds.items()
        ]
        root = source.parent / "recovery"
        root.mkdir()
        Projection(view).stage(root, view)
        args = cmd.copy()
        args[args.index("--name") + 1] = name
        args[args.index(f"{source}:/scan:ro")] = f"{root}:/scan:ro"
        seconds = int(deadline - time.monotonic())
        if seconds < 1:
            receipt["status"] = "NO_REMAINING_BUDGET"
            return {}
        receipt.update(timeout_seconds=seconds, container=name)
        started = True
        code, raw = await capture(args, seconds)
        digest = hashlib.sha256(raw).hexdigest()
        receipt.update(exit_code=code, report_sha256=digest)
        obj = json.loads(raw)
        if code or obj["version"] != version or obj["errors"] != []:
            receipt["status"] = "INCOMPLETE"
            return {}

        def clean(path: str) -> str:
            return path.removeprefix("/scan/").removeprefix("./")

        if {clean(p) for p in obj["paths"]["scanned"]} != set(view) or obj["paths"].get(
            "skipped"
        ):
            receipt["status"] = "UNCONFIRMED"
            return {}
        recovered = {}
        for hit in obj["results"]:
            path = clean(hit["path"])
            key = hit["check_id"]
            rule_info(key)
            a, b = hit["start"], hit["end"]
            line, col = a["line"], a["col"]
            if not all(type(v) is int for v in (line, col, b["line"], b["col"])):
                raise ValueError
            left, right = bounds[path, line]
            if b["line"] != line or not left <= col < b["col"] <= right:
                raise ValueError
            text = view[path].split("\n")[line - 1].encode()
            text[: col - 1].decode()
            text[: b["col"] - 1].decode()
            recovered[path, line, key, col] = {
                "scanner": "semgrep",
                "scope": "isolated_expression",
                "report_sha256": digest,
            }
        receipt.update(status="PARSED_FRAGMENTS", matches=len(recovered))
        return recovered
    except TimeoutError:
        receipt["status"] = "TIMEOUT"
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        OSError,
        RecursionError,
    ):
        receipt["status"] = "FAILED"
    finally:
        if started:
            try:
                receipt["cleanup_exit_code"], _ = await capture(
                    [*docker, "rm", "-f", name], 10
                )
            except (OSError, TimeoutError, ValueError):
                receipt["cleanup_error"] = True
    return {}
