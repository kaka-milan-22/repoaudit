"""Correlate only independently identifiable, single-operation DOM writes."""

from collections import defaultdict
from pathlib import Path

from tree_sitter import Node

from .acquisition import Snapshot
from .boundary_rules import field, nodes, text
from .language_ir import parser
from .models import Finding, Report

# Restrict RHS syntax so a second operation cannot be hidden inside the write.
VALUE_NODES = {
    "binary_expression",
    "member_expression",
    "identifier",
    "property_identifier",
    "this",
    "string",
    "string_fragment",
    "escape_sequence",
    "parenthesized_expression",
}


def operand(
    root: Node, line: str, row: int, column_kind: object
) -> tuple[int, int] | None:
    raw = line.encode()
    first = len(raw) - len(raw.lstrip())
    if first == len(raw):
        return None
    point = (row, first)
    stmt: Node | None = root.descendant_for_point_range(point, (row, first + 1))
    while stmt and stmt.type != "expression_statement":
        stmt = stmt.parent
    if (
        not stmt
        or stmt.has_error
        or stmt.start_point != point
        or stmt.end_point.row != row
    ):
        return None
    tail = raw[stmt.end_point.column :].lstrip()
    if tail and not tail.startswith(b"//"):
        return None
    write = stmt.named_children[0]
    left, right = field(write, "left"), field(write, "right")
    if (
        write.type != "assignment_expression"
        or not left
        or not right
        or left.type != "member_expression"
        or text(field(left, "property")) not in {"innerHTML", "outerHTML"}
        or any(n.type not in VALUE_NODES for n in nodes(left))
        or any(n.type not in VALUE_NODES for n in nodes(right))
    ):
        return None

    def column(byte: int) -> int:
        prefix = raw[:byte].decode()
        return 1 + (
            len(prefix.encode("utf-16-le")) // 2
            if column_kind == "utf16CodeUnits"
            else len(prefix)
        )

    return column(right.start_point.column), column(right.end_point.column)


def merge_codeql(snapshot: Snapshot, report: Report) -> None:
    native = {
        (f.evidence.file, f.evidence.line): f
        for f in report.findings
        if f.id == "RA-DOM-CONTEXT"
        and f.evidence.indicator == "HTML_FRAGMENT"
        and "CWE-79" in f.weaknesses
        and f.supporting_evidence
        and f.supporting_evidence[-1].indicator == "markup assignment"
        and f.supporting_evidence[-1].line == f.evidence.line
    }
    matches: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    sources: dict[str, tuple[Node, list[str]]] = {}
    for f in report.findings:
        where = (f.evidence.file, f.evidence.line)
        target = native.get(where)
        if (
            f.id != "CodeQL/js/xss"
            or not target
            or f.evidence.digest != target.evidence.digest
        ):
            continue
        row = f.scanner_evidence[0]
        loc = row["location"]
        if not isinstance(loc, dict) or loc["end_line"] != where[1]:
            continue
        if loc["start_column"] is None or loc["end_column"] is None:
            continue
        name, number = where
        ext = Path(name).suffix
        if ext not in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            continue
        if name not in sources:
            content = snapshot.files[name]
            sources[name] = (
                parser(ext).parse(content.encode()).root_node,
                content.split("\n"),
            )
        root, lines = sources[name]
        if operand(root, lines[number - 1], number - 1, row["column_kind"]) == (
            loc["start_column"],
            loc["end_column"],
        ):
            matches[where].append(f)

    removed = set()
    for where, alerts in matches.items():
        # Different CodeQL paths remain independently addressable Findings.
        if len(alerts) != 1:
            continue
        alert = alerts[0]
        target = native[where]
        target.scanner_evidence = [
            {
                "scanner": "RepoAudit",
                "rule_id": target.id,
                "level": target.severity,
                "ordered_evidence": [
                    e.model_dump()
                    for e in [*target.supporting_evidence, target.evidence]
                ],
            },
            *alert.scanner_evidence,
        ]
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        target.severity = min((target.severity, alert.severity), key=order.index)
        removed.add(id(alert))
    before = len(report.findings)
    report.findings = [f for f in report.findings if id(f) not in removed]
    report.metadata["cross_scanner_dedup"] = {
        "before": before,
        "merged": len(removed),
        "displayed": len(report.findings),
    }
