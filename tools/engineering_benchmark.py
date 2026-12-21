"""Offline telemetry for one pinned object store. No target checkout or code execution."""

import argparse
import asyncio
import hashlib
import json
import resource
import sys
import time
from collections import Counter
from importlib.metadata import version
from pathlib import Path

from repoaudit.config import Config, separate_state
from repoaudit.orchestrator import audit
from repoaudit.scanners import CATALOG, official_config

PINS = {
    name: entry["commit"]
    for name, entry in json.loads(
        (
            Path(__file__).resolve().parents[1] / "docs/v0.2.10/receipts.json"
        ).read_bytes()
    )["projects"].items()
}
PINS["AnB"] = "2327133a79893505b28db882ae372524f556aed8"


def run(directory, project):
    target = (directory / project).resolve(strict=True)
    if not (target / ".git").is_dir():
        raise ValueError("A local Git object store is required")
    separate_state(str(target))
    cfg = official_config(Config())
    start = time.monotonic()
    report = asyncio.run(
        audit(str(target), PINS[project], "deep", True, True, cfg, codeql=True)
    )
    elapsed = time.monotonic() - start
    if report.commit_sha != PINS[project]:
        raise ValueError("Unexpected snapshot")
    meta = report.metadata
    db = {key: meta.get(key) for key in ("trivy_database", "osv_databases")}
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "version": version("repoaudit"),
        "commit": report.commit_sha,
        "wall_s": round(elapsed, 3),
        "peak_rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
        "inventory": report.inventory,
        "status": report.scan_outcome,
        "coverage": {
            k: [c.analyzed, c.total]
            for k, c in report.coverage.items()
            if k
            in {
                "static_rules",
                "sensitive_data_flow",
                "inventory",
                "language_parser",
                "dependency_audit",
            }
        },
        "checks": {
            c.name: [c.outcome, c.failure_kind, c.duration_seconds]
            for c in report.checks
        },
        "resolution": meta.get("security_resolution"),
        "flow_verification": dict(Counter(f.verification for f in report.flows)),
        "ir_limits": meta.get("ir_limits"),
        "barriers": dict(
            Counter(row["reason"] for row in meta.get("ir_boundary_sample", []))
        ),
        "first_gap_reasons": dict(
            Counter(
                (row.get("first_observed_gap") or {}).get("reason", "unspecified")
                for row in meta.get("ir_source_gap_sample", [])
            )
        ),
        "omitted_rule_matches": meta.get("rule_match_limits", {}).get(
            "omitted_matches"
        ),
        "projection": {
            k: row["counts"] for k, row in meta.get("scanner_coverage", {}).items()
        },
        "db": report.dependency_assessment["database_freshness"],
        "database_metadata_sha256": hashlib.sha256(
            json.dumps(db, sort_keys=True).encode()
        ).hexdigest(),
        "catalog_sha256": hashlib.sha256(
            json.dumps(CATALOG, sort_keys=True).encode()
        ).hexdigest(),
        "policy_sha256": meta.get("rule_set_provenance", {})
        .get("semgrep", {})
        .get("sha256"),
        "ai_requests": meta["llm_usage"]["requests_sent"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("project", choices=PINS)
    args = parser.parse_args()
    print(json.dumps(run(args.directory, args.project), indent=2))
