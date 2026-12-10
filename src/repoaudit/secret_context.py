"""Classify scanner observations locally; return only fixed labels and reasons."""

import base64
import binascii
import re
from pathlib import PurePosixPath


def patterned(value: str) -> bool:
    candidates = [value]
    try:
        candidates.append(base64.b64decode(value, validate=True).decode("ascii"))
    except (ValueError, binascii.Error):
        pass
    # Require multiple long ordered runs or one repeated unit covering the value.
    for text in candidates:
        if len(text) < 12:
            continue
        runs = []
        start = 0
        for i in range(1, len(text) + 1):
            if (
                i < len(text)
                and ord(text[i]) - ord(text[i - 1]) == 1
                and text[i].isalnum()
                and text[i - 1].isalnum()
            ):
                continue
            if i - start >= 6:
                runs.append(i - start)
            start = i
        if (
            sum(runs) >= max(12, len(text) * 0.6)
            or (len(runs) >= 2 and sum(runs) >= max(15, len(text) / 2))
            or re.fullmatch(r"(.{1,8})\1{3,}", text)
        ):
            return True
    return False


def classify(path: str, source: str, line: int, rule: str) -> tuple[str, str]:
    lines = source.split("\n")
    text = lines[line - 1][:4096]
    literals = re.findall(r"""["'`]([^"'`\n]{8,256})["'`]""", text)
    test = bool(
        re.search(
            r"(?:_test\.go|(?:^|/)(?:tests?|fixtures)/|(?:^|/)test_[^/]+\.py|\.(?:test|spec)\.[jt]sx?$)",
            path,
        )
    )
    around = "\n".join(lines[max(0, line - 40) : line + 40])[:16000]
    assertion = re.search(
        r"\bt\.(?:Errorf?|Fatalf?|TempDir)\(|\bassert\b|\bexpect\(", around
    )
    placeholder = any(
        re.fullmatch(
            r"(?i)(?:your[_-](?:api[_-])?key(?:[_-]here)?|<[^>]{1,30}>|\[redacted\]|replace[_-]me)",
            v,
        )
        for v in literals
    )
    # A second unrelated placeholder or comment must not excuse a real token.
    value = max(literals, key=len, default="")
    if placeholder and len(literals) == 1 and rule == "generic-api-key":
        return "PLACEHOLDER", "Explicit replacement marker."
    if (
        test
        and assertion
        and rule == "generic-api-key"
        and value
        and patterned(value)
        and all(len(v) < 24 or patterned(v) for v in literals)
    ):
        return (
            "SYNTHETIC_TEST_SECRET",
            "Ordered or repeated fixture bytes in a test with executable assertions.",
        )
    if PurePosixPath(path).suffix in {".md", ".rst"} and value and patterned(value):
        return (
            "DOCUMENTATION_EXAMPLE",
            "Illustrative patterned literal in documentation.",
        )
    return (
        "POTENTIAL_SECRET",
        "Scanner signal retained; origin, validity and production use are unverified.",
    )
