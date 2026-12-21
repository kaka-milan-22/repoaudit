"""Additional bounded checks on the acquired text only. No target imports."""

import ast
import hashlib
from importlib.resources import files

from .acquisition import Snapshot
from .models import Check, Report

MAX_FINDINGS = 8192


def provenance() -> dict[str, object]:
    from . import go_quality, python_web_flow, rust_quality

    return {
        module.__name__.split(".")[-1]: {
            "version": module.RULE_VERSION,
            "sha256": hashlib.sha256(
                files("repoaudit")
                .joinpath(module.__name__.split(".")[-1] + ".py")
                .read_bytes()
            ).hexdigest(),
        }
        for module in (python_web_flow, go_quality, rust_quality)
    }


def inspect_sources(
    snapshot: Snapshot,
    trees: dict[str, ast.Module],
    report: Report,
    *,
    enable_flow: bool,
    enable_rules: bool,
) -> None:
    from .go_quality import MAX_FINDINGS as GO_LIMIT
    from .go_quality import inspect_go
    from .python_web_flow import MAX_HITS, inspect_python
    from .rust_quality import MAX_FILE, inspect_rust

    start = len(report.findings)
    gaps: dict[str, str] = {}
    visited = 0
    partial = 0
    for name in sorted(snapshot.files):
        if not (
            name.endswith((".go", ".rs")) or (enable_flow and name.endswith(".py"))
        ):
            continue
        # Reserve a complete file rather than truncating an emitted path.
        reserve = (
            GO_LIMIT
            if name.endswith(".go")
            else MAX_FILE
            if name.endswith(".rs")
            else MAX_HITS
        )
        if len(report.findings) - start + reserve > MAX_FINDINGS or visited >= 12000:
            gaps[name] = "aggregate budget"
            continue
        source = snapshot.files[name]
        if len(source.encode()) > 256 << 10:
            gaps[name] = "file budget"
            continue
        visited += 1
        try:
            if name.endswith(".py"):
                if name in trees:
                    inspect_python(name, source, trees[name], report)
                else:
                    gaps[name] = "Python AST unavailable"
            else:
                go = report.metadata.get("go_quality")
                before = go["analyzed"] if isinstance(go, dict) else 0
                inspect = inspect_go if name.endswith(".go") else inspect_rust
                inspect(
                    name,
                    source,
                    report,
                    enable_flow=enable_flow,
                    enable_rules=enable_rules,
                )
                if name.endswith(".go"):
                    go = report.metadata.get("go_quality")
                    if not isinstance(go, dict) or go["analyzed"] == before:
                        gaps[name] = "Go analysis incomplete. See go_quality."
                else:
                    records = report.metadata.get("rust_quality_files")
                    if isinstance(records, dict) and name in records:
                        entry = records[name]
                        if entry["status"] == "PARTIAL":
                            partial += 1
                        elif entry["status"] != "ANALYZED":
                            gaps[name] = entry["reason"]
        except (ValueError, RecursionError, OverflowError, SyntaxError):
            gaps[name] = "source analysis failed"
    if partial:
        report.metadata["rust_partial_files"] = partial
    if gaps:
        report.metadata["structured_analysis_gaps"] = gaps
        report.checks.append(
            Check(
                name="structured source analysis",
                status="FAILED",
                failure_reason="INCOMPLETE_ANALYSIS",
                detail=f"{len(gaps)} inputs incomplete. See structured_analysis_gaps.",
            )
        )
