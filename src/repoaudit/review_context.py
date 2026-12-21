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


STARTUP_PATH = r"\$(?:HOME|\{HOME\})/(\.(?:zshrc|bashrc))\b"
STARTUP_WRITE = r">\s*['\"]?" + STARTUP_PATH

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
    line = re.sub(
        r"""(?:/Users/|/home/|[A-Za-z]:\\Users\\)[^"'\s;]+""", "[HOME_PATH]", line
    )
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
        r"(?i)(?:password|passwd|secret|token|api[_-]?key|authorization|mnemonic|seed[_ ]?phrase|private[_ ]?key|credential|access[_-]?key|passphrase)\b\s*[:=].*",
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
    lines = source.split("\n")
    line = lines[number - 1]
    if "PRIVATE KEY-----" in source:
        for previous in reversed(lines[:number]):
            if "PRIVATE KEY-----" in previous:
                if "BEGIN" in previous or previous == line:
                    return "[REDACTED]"
                break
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
    if shell(file, source):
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
        # Shell arguments, here-docs and continuations can be unquoted secrets.
        # Keep a closed vocabulary plus correlated variable identifiers.
        line = re.split(r"\s+#", line, maxsplit=1)[0]
        if re.search(r"\.zshrc\b", line):
            classes.append(".zshrc")
        if re.search(STARTUP_WRITE, line):
            classes.append("HOME_STARTUP_WRITE")
        elif re.search(r"(^|\s)(?:cmp|cat|grep|read|tar)\s", line):
            classes.append("READ_OR_COMPARE")
        if re.search(r"\bHOME=", line):
            classes.append("HOME_ASSIGNMENT")

        def token(m: re.Match[str]) -> str:
            word = m[0]
            if word == "$":
                return "$"
            if word in SHELL_WORDS:
                return word
            if word.startswith("$") or line[m.end() :].startswith("="):
                name = word.lstrip("${").rstrip("}")
                return ("$" if word.startswith("$") else "") + (
                    name if name in SHELL_WORDS else mask(name)
                )
            return "[REDACTED]"

        result = re.sub(r"\$\{?\w+\}?|\$|[^\s$=()<>;&|]+", token, line[:2048]).strip()
        return (result[:390] + (" [" + ", ".join(classes) + "]" if classes else ""))[
            :512
        ]
    return redact(re.split(r"(?:#|//|/\*)", line, maxsplit=1)[0]).strip()


def enclosing(file: str, source: str, number: int, radius: int = 3) -> list[int]:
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
        dict.fromkeys(
            [start, *range(max(start, number - radius), min(end, number + radius) + 1)]
        )
    )


def line_digest(source: str) -> str:
    return hashlib.sha256(source.encode()).hexdigest()


SHELL_WORDS = frozenset(
    [
        "HOME",
        "PATHS",
        "PATH",
        "TMPDIR",
        "fixture",
        "tmp",
        "tmpdir",
        "export",
        "unset",
        "mktemp",
        "-d",
        "trap",
        "EXIT",
        "umask",
        "if",
        "elif",
        "then",
        "else",
        "fi",
        "for",
        "do",
        "done",
        "in",
        "while",
        "case",
        "esac",
        "test",
        "[",
        "]",
        "-e",
        "-f",
        "-r",
        "-w",
        "cat",
        "read",
        "printf",
        "echo",
        "grep",
        "cmp",
        "tar",
        "cp",
        "mv",
        "rm",
        "chmod",
        "mkdir",
        "sh",
        "bash",
        "backup",
        "restore",
        "--no-upload",
    ]
)


def shell(file: str, source: str) -> bool:
    path = PurePosixPath(file)
    return (
        path.suffix.lower() in {".sh", ".bash", ".zsh"}
        or path.name in {".bashrc", ".zshrc", ".profile"}
        or bool(re.match(r"^#![^\n]{0,120}\b(?:bash|sh|zsh)\b", source))
    )


def purpose(file: str) -> str:
    hints = [
        word
        for word in ("test", "fixture", "backup", "production")
        if re.search(rf"(?:^|[./_-]){word}s?(?:[./_-]|$)", file.lower())
    ]
    return ", ".join(hints) or "Unknown"


def related(
    file: str, source: str, number: int, expanded: bool
) -> list[tuple[int, str]]:
    """Bounded lexical hints. These do not assert control flow or runtime effects."""
    lines = source.split("\n")
    start = max(1, number - 100)
    before = range(number - 1, start - 1, -1)
    rows: list[tuple[int, str]] = []
    if shell(file, source):
        for i in before:
            line = lines[i - 1].strip()
            if re.match(
                r"^(?:export )?[A-Za-z_]\w*=\s*[\"']?\(?$", line
            ) and not re.search(r"\bHOME=", line):
                var = line.split("=")[0].split()[-1]
                end = next(
                    (
                        j
                        for j in range(number + 1, min(len(lines), number + 100) + 1)
                        if lines[j - 1].strip() in {'"', "'", ")"}
                    ),
                    None,
                )
                if end:
                    rows.extend([(i, "possible path list start"), (end, "list end")])
                    for j in range(end + 1, min(len(lines), end + 200) + 1):
                        if re.search(r"\$\{?" + re.escape(var) + r"\b", lines[j - 1]):
                            rows.append((j, "list reference"))
                            if j < len(lines):
                                rows.append((j + 1, "list consumer"))
                            if not expanded or len(rows) >= 6:
                                break
                break
        # Later comparisons can be independent findings. Keep the nearest
        # matching write as a redacted hint within the same HOME binding.
        startup = re.search(STARTUP_PATH, lines[number - 1])
        if startup:
            for i in before:
                line = lines[i - 1].strip()
                if line.startswith("#"):
                    continue
                if re.search(r"\bHOME=", line):
                    break
                write = re.search(STARTUP_WRITE, line)
                if write and write[1] == startup[1]:
                    rows.append((i, "possible earlier startup write"))
                    break
        for pattern, role in [
            (r"\bHOME=", "HOME binding"),
            (r"\bmktemp\b", "temporary directory"),
            (r"^\s*trap\b", "cleanup"),
            (r"^\s*(?:if |case |\w+\s*\(\))", "branch or function"),
        ]:
            location = next(
                (
                    i
                    for i in before
                    if re.search(pattern, lines[i - 1])
                    and not lines[i - 1].lstrip().startswith("#")
                ),
                None,
            )
            if location:
                rows.append((location, role))
        if expanded:
            for j in range(number + 1, min(len(lines), number + 400) + 1):
                if re.search(
                    r"\b(?:cmp|tar|present_paths)\b", lines[j - 1]
                ) and not lines[j - 1].lstrip().startswith("#"):
                    if "present_paths" in lines[j - 1] and any(
                        role == "list helper" for _, role in rows
                    ):
                        continue
                    rows.append(
                        (
                            j,
                            "list helper"
                            if "present_paths" in lines[j - 1]
                            else "possible archive or comparison",
                        )
                    )
                    if len(rows) >= 9:
                        break
        for i in range(
            number + 1, min(len(lines), number + (60 if expanded else 12)) + 1
        ):
            if re.search(
                r"\b(?:cmp|backup|restore|tar|if)\b", lines[i - 1]
            ) and not lines[i - 1].lstrip().startswith("#"):
                rows.append((i, "subsequent operation"))
        return rows
    scope = enclosing(file, source, number, 18 if expanded else 6)
    if scope:
        rows.append((scope[0], "enclosing function"))
    names = set(re.findall(r"\b[A-Za-z_]\w*\b", lines[number - 1][:512]))
    for i in before:
        line = lines[i - 1][:512]
        if scope and i < scope[0]:
            break
        if re.match(r"\s*(if|case|match|switch|guard)\b", line):
            rows.append((i, "nearby condition"))
        elif (match := re.search(r"(\w+)\s*:?=(?!=)", line)) and match[1] in names:
            rows.append((i, "possible definition"))
        if len(rows) >= 4:
            break
    if scope and scope[0] == number:
        for i in enclosing(file, source, number, 32):
            if (
                i > number
                and re.search(
                    r"(?i)\b(?:if|guard|return)\b|replace|redact|verify", lines[i - 1]
                )
                and not lines[i - 1].lstrip().startswith(("#", "//", "/*", "*"))
            ):
                rows.append((i, "control or transformation"))
                if len(rows) >= 5:
                    break
    rows.extend(
        (i, "function context")
        for i in sorted(scope, key=lambda i: abs(i - number))
        if lines[i - 1].strip() not in {"", "}", "{"}
        and not lines[i - 1].lstrip().startswith(("#", "//", "/*", "*"))
    )
    return rows
