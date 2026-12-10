"""Bounded source excerpts and conservative disclosure for semantic review."""

import hashlib
import re
from contextvars import ContextVar
from functools import lru_cache
from pathlib import PurePosixPath

from tree_sitter import Tree

from .language_ir import FUNCTIONS, GRAMMARS, parser
from .report_privacy import TOKEN

# Only unambiguous public protocol vocabulary survives inside ordinary literals.
SAFE = frozenset(
    [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "https",
        "http",
        "application/json",
        "text/plain",
        "utf-8",
        "utf8",
        "base64",
        "json",
        "ascii",
        "read",
        "write",
    ]
)
SENSITIVE = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|authorization|mnemonic|seed[_ ]?phrase|private[_ ]?key|bearer|credential)"
)
LITERAL = re.compile(r"""(?P<q>["'`])(?:\\.|(?!(?P=q)).)*(?P=q)|["'`].*$""")
IMPORT = re.compile(
    r'^\s*(?:import\s+)?(?:[._\w]+\s+)?["`]([a-zA-Z0-9._/-]{1,160})["`]\s*;?\s*$'
)


packet_labels: ContextVar[dict[str, str] | None] = ContextVar(
    "packet_labels", default=None
)


def mask(value: str) -> str:
    labels = packet_labels.get()
    if labels is None:
        return "[REDACTED]"
    return labels.setdefault(
        value, "[REDACTED]" if not labels else f"[REDACTED_{len(labels) + 1}]"
    )


def redact(line: str, *, go_import: bool = False) -> str:
    line = TOKEN.sub("[REDACTED]", line)
    line = "".join(c if c.isprintable() or c == "\t" else " " for c in line[:2048])
    if (
        go_import
        and (match := IMPORT.fullmatch(line))
        and not SENSITIVE.search(match[1])
        and not re.search(r"[a-zA-Z0-9_-]{24,}", match[1])
    ):
        return line.strip()
    line = re.sub(r"""(?i)\b(?:[a-z][\w+.-]*://)[^\s"'<>]+""", "[URL]", line)
    line = LITERAL.sub(
        lambda m: (
            m[0]
            if m[0][1:-1] in SAFE and not SENSITIVE.search(line)
            else '"' + mask(m[0].strip("\"'`")) + '"'
        ),
        line,
    )
    line = re.sub(
        r"(?i)(?:password|passwd|secret|token|api[_-]?key|authorization|mnemonic|seed[_ ]?phrase|private[_ ]?key)\b\s*[:=].*",
        "[REDACTED]",
        line,
    )
    line = re.sub(
        r"(?i)\b(?:basic|bearer)\s+\S+|[\w.+-]+@[\w.-]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:\+?\d[ -]?){9,}",
        "[REDACTED]",
        line,
    )
    return re.sub(r"[A-Za-z0-9_+/=-]{20,}", "[REDACTED]", line)[:512]


@lru_cache(maxsize=8)
def syntax(ext: str, source: str) -> Tree:
    return parser(ext).parse(source.encode())


def source_line(file: str, source: str, number: int) -> str:
    line = source.split("\n")[number - 1]
    ext = PurePosixPath(file).suffix
    if ext in GRAMMARS and len(source.encode()) <= 256 << 10:
        tree = syntax(ext, source)
        start = len(line[: len(line) - len(line.lstrip())].encode())
        node = tree.root_node.descendant_for_point_range(
            (number - 1, start), (number - 1, start)
        )
        while node:
            if node.type in {"import_spec", "import_declaration"} and ext == ".go":
                return redact(line, go_import=True)
            if (
                node.type in ("comment", "line_comment", "block_comment")
                or node.start_point.row < number - 1
                and ("string" in node.type or "comment" in node.type)
            ):
                return "[REDACTED]"
            node = node.parent
    if (
        not line.strip()
        or re.search(r"(?i)^(?:[a-z]+ ){11,}[a-z]+[.!]?$", line.strip())
        or re.search(r"(?i)PRIVATE KEY-----|seed phrase|^\s*(?:#|//|/\*|\*)", line)
    ):
        return "[REDACTED]"
    if ext in {".sh", ".bash", ".zsh"}:
        # Emit only fixed taxonomy labels. Never interpolate path components.
        classes = [
            label
            for pattern, label in (
                (r"/Library/LaunchAgents/", "USER_LAUNCH_AGENT"),
                (r"/Library/LaunchDaemons/", "SYSTEM_LAUNCH_DAEMON"),
                (r"/systemd/(?:system|user)/", "SYSTEMD_UNIT"),
                (r"/(?:var/)?tmp/|\$\{?TMPDIR", "TEMPORARY_PATH"),
            )
            if re.search(pattern, line)
        ]
        line = re.sub(r"""(?:/Users/|/home/)[^"'\s;]+""", "[HOME_PATH]", line)
        line = re.sub(
            r"""(?:~|\$HOME|\$\{HOME\})?/(?:Library/LaunchAgents|Library/LaunchDaemons|etc/systemd/(?:system|user)|tmp|var/tmp)/[^"'\s;]*""",
            "[PATH]",
            line,
        )
        result = redact(re.split(r"\s+#", line, maxsplit=1)[0]).strip()
        return result + (
            " [" + ", ".join(classes) + "]"
            if classes and not SENSITIVE.search(line)
            else ""
        )
    return redact(re.split(r"\s+(?:#|//)\s", line, maxsplit=1)[0]).strip()


def enclosing(file: str, source: str, number: int) -> list[int]:
    ext = PurePosixPath(file).suffix
    if ext not in GRAMMARS or len(source.encode()) > 256 << 10:
        return []
    line = source.split("\n")[number - 1]
    col = len(line[: len(line) - len(line.lstrip())].encode())
    node = syntax(ext, source).root_node.descendant_for_point_range(
        (number - 1, col), (number - 1, col)
    )
    while node and node.type not in FUNCTIONS:
        node = node.parent
    if not node:
        return []
    start, end = node.start_point.row + 1, node.end_point.row + 1
    return list(
        dict.fromkeys([start, *range(max(start, number - 3), min(end, number + 3) + 1)])
    )


def line_digest(source: str) -> str:
    return hashlib.sha256(source.encode()).hexdigest()
