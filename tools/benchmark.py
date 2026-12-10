"""Run each labeled case through static analysis only; fixture strings are never executed."""

import hashlib
import json
import resource
import sys
import time
from pathlib import Path

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze


def run() -> dict[str, object]:
    corpus = (
        Path(__file__).resolve().parents[1] / "tests/fixtures/deep/corpus.json"
    ).read_bytes()
    results = []
    counts = {k: 0 for k in ("TP", "FP", "TN", "FN")}
    start = time.monotonic()
    for case in json.loads(corpus):
        r = analyze(Snapshot("synthetic", files=case["files"]), "deep")
        actual = any(
            f.sink and f.verification == "STATIC_PATH_VERIFIED" for f in r.flows
        )
        expected = case["expected_static_path"]
        metric = ("T" if expected == actual else "F") + ("P" if actual else "N")
        counts[metric] += 1
        partial = any(f.verification == "PARTIAL_PATH" for f in r.flows)
        rule = case["required_signal"]
        results.append(
            {
                "language": case["language"],
                "case": case["case"],
                "outcome": metric,
                "expected_static_path": expected,
                "observed_static_path": actual,
                "auxiliary_expectations_met": (
                    rule is None or any(f.id == rule for f in r.findings)
                )
                and (not case["expected_partial"] or partial)
                and not any(
                    f.verification == case["forbidden_verification"] for f in r.flows
                ),
            }
        )
    tp = counts["TP"]
    precision = tp / max(1, tp + counts["FP"])
    recall = tp / max(1, tp + counts["FN"])
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "corpus_sha256": hashlib.sha256(corpus).hexdigest(),
        "classification": "ground-truth sensitive source-to-sink path vs a STATIC_PATH_VERIFIED detection; partial paths receive no positive credit",
        "cases": len(results),
        **counts,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / max(1e-12, precision + recall),
        "duration_seconds": time.monotonic() - start,
        "process_peak_rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
        "llm_tokens": 0,
        "results": results,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
