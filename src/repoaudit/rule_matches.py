"""Bound positive rule evidence and keep offsets in source order."""

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import chain, islice, pairwise
from pathlib import PurePosixPath

from .lifecycle import hook_offsets
from .models import Evidence

PER_RULE_FILE = 256
PER_FILE = 1024
PER_SCAN = 32_768
DETAIL_LIMIT = 4096

type Location = tuple[str, int]
type OffsetCache = dict[str, list[Location]]


def offsets(
    rule: str, pattern: re.Pattern[str], path: PurePosixPath, text: str
) -> Iterator[int]:
    if rule == "RA-LIFECYCLE":
        yield from hook_offsets(text)
        return
    starts = (m.start() for m in pattern.finditer(text))
    if rule != "RA-PERSIST" or path.suffix != ".go" or len(text.encode()) > 256 << 10:
        yield from starts
        return

    # Ignore every package/import declaration, including grouped imports.
    # Tree-sitter uses bytes, Python regexes use Unicode character positions.
    first = next(starts, None)
    if first is None:
        return
    from .review_context import syntax

    declarations = (
        node
        for node in syntax(".go", text).root_node.named_children
        if node.type in {"import_declaration", "package_clause"}
    )
    declaration = next(declarations, None)
    cursor = byte = 0
    for start in chain((first,), starts):
        byte += len(text[cursor:start].encode())
        cursor = start
        while declaration is not None and byte >= declaration.end_byte:
            declaration = next(declarations, None)
        if declaration is None:
            yield start
            yield from starts
            break
        if byte < declaration.start_byte:
            yield start


@dataclass
class MatchBudget:
    emitted: int = 0
    omitted: int = 0
    omitted_details: int = 0
    truncations: list[dict[str, object]] = field(default_factory=list)

    def collect(
        self, name: str, rule: str, starts: Iterator[int], hits: list[Location]
    ) -> None:
        room = {
            "PER_RULE_FILE": PER_RULE_FILE,
            "PER_FILE": PER_FILE - len(hits),
            "PER_SCAN": PER_SCAN - self.emitted,
        }
        limit = min(room.values())
        previous = len(hits)
        hits.extend((rule, start) for start in islice(starts, limit))
        self.emitted += len(hits) - previous
        first = next(starts, None)
        if first is None:
            return
        # Count the rest without retaining locations or materializing more evidence.
        count = 1 + sum(1 for _ in starts)
        self.omitted += count
        if len(self.truncations) >= DETAIL_LIMIT:
            self.omitted_details += 1
            return
        self.truncations.append(
            {
                "file": name,
                "rule": rule,
                "reason": next(
                    k for k, remaining in room.items() if remaining == limit
                ),
                "omitted_matches": count,
                "first_omitted_offset": first,
            }
        )

    def summary(self) -> dict[str, int]:
        return {
            "per_rule_per_file": PER_RULE_FILE,
            "per_file": PER_FILE,
            "per_scan": PER_SCAN,
            "detail_limit": DETAIL_LIMIT,
            "emitted_matches": self.emitted,
            "omitted_matches": self.omitted,
            "omitted_detail_rows": self.omitted_details,
        }


def _order(item: Location) -> tuple[int, str]:
    return item[1], item[0]


def source_order(
    hits: list[Location], cache: OffsetCache | None, digest: str
) -> list[Location]:
    """Reuse only a complete, independently re-enumerated position index."""
    previous = cache.get(digest) if cache is not None else None
    if (
        isinstance(previous, list)
        and len(previous) == len(hits)
        and all(
            isinstance(row, tuple)
            and len(row) == 2
            and isinstance(row[0], str)
            and type(row[1]) is int
            for row in previous
        )
        and set(previous) == set(hits)
        and all(_order(a) < _order(b) for a, b in pairwise(previous))
    ):
        return previous
    hits.sort(key=_order)
    if cache is not None:
        cache[digest] = hits
    return hits


def locations(
    name: str, text: str, hits: list[Location], titles: dict[str, str]
) -> Iterator[tuple[str, int, Evidence]]:
    """Advance once through the text and hash each touched line once."""
    left = number = 0
    right = -1
    digest = ""
    for rule, start in hits:
        if start > right:
            number += text.count("\n", left, start) + (number == 0)
            left = text.rfind("\n", left, start) + 1
            right = text.find("\n", start)
            if right == -1:
                right = len(text)
            digest = hashlib.sha256(text[left:right].rstrip("\r").encode()).hexdigest()
        yield (
            rule,
            start,
            Evidence(
                file=name,
                line=number,
                column=start - left + 1,
                digest=digest,
                indicator=titles[rule],
            ),
        )
