"""Score inert labeled examples and verify every reported source-line digest."""

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze


def evaluate(case: dict[str, Any]) -> dict[str, Any]:
    files = case["files"]
    report = analyze(Snapshot("synthetic", files=files), "standard")
    hits = [f for f in report.findings if f.id == case["rule"]]
    valid = all(
        hashlib.sha256(
            files[e.file].split("\n")[e.line - 1].rstrip("\r").encode()
        ).hexdigest()
        == e.digest
        for f in hits
        for e in [f.evidence, *f.supporting_evidence]
    )
    return {
        "label": case["label"],
        "rule": case["rule"],
        "expected": case["expected"],
        "detected": bool(hits),
        "evidence_valid": valid if hits else None,
    }


def metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp, fp, tn, fn = (
        sum(r["expected"] == expected and r["detected"] == actual for r in rows)
        for expected, actual in (
            (True, True),
            (False, True),
            (False, False),
            (True, False),
        )
    )
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "F1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def heldout(directory: Path, root: Path) -> list[dict[str, Any]]:
    rows = []
    for entry in json.loads((root / "docs/v0.2.6/heldout-inputs.json").read_bytes()):
        name = Path(entry["path"]).name
        blob = (directory / name).read_bytes()
        if (
            hashlib.sha1(f"blob {len(blob)}\0".encode() + blob).hexdigest()
            != entry["sha"]
        ):
            raise ValueError("held-out fixture blob mismatch")
        source = blob.decode()
        rule = "RA-TMP-SHARED" if name.endswith(".py") else "RA-DOM-CONTEXT"
        report = analyze(Snapshot("external-fixture", files={name: source}), "standard")
        locations = {f.evidence.line for f in report.findings if f.id == rule}
        for line, contents in enumerate(source.splitlines(), 1):
            marker = re.match(r"^\s*(?://|#)\s*(ruleid|ok):", contents)
            if marker:
                rows.append(
                    {
                        "label": f"{name}:{line + 1}",
                        "rule": rule,
                        "expected": marker[1] == "ruleid",
                        "detected": line + 1 in locations,
                    }
                )
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--heldout",
        type=Path,
        help="Directory with the three pinned upstream test files",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    rows = (
        heldout(args.heldout, root)
        if args.heldout
        else [
            evaluate(c)
            for c in json.loads(
                (root / "tests/fixtures/deep/boundaries.json").read_bytes()
            )
        ]
    )
    print(
        json.dumps(
            {
                "scope": "external upstream rule annotations"
                if args.heldout
                else "development synthetic cases",
                "overall": metrics(rows),
                "per_rule": {
                    rule: metrics([r for r in rows if r["rule"] == rule])
                    for rule in sorted({r["rule"] for r in rows})
                },
                "cases": rows,
            },
            indent=2,
        )
    )
