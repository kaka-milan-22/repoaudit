"""Score the frozen browser corpus as inert source text."""

import hashlib
import json
from pathlib import Path

from detection_benchmark import evaluate, metrics

FROZEN_SHA256 = "5bbf8eb418ea434a7424c4d95e53c1aa12066fcebda0e74e96adee20cf9a5cba"


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    raw = (root / "docs/browser-boundary/validation-inputs.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FROZEN_SHA256:
        raise SystemExit("Frozen browser corpus digest mismatch")
    rows = [evaluate(case) for case in json.loads(raw)]
    if any(row["evidence_valid"] is False for row in rows):
        raise SystemExit("Invalid evidence digest")
    print(json.dumps({"metrics": metrics(rows), "cases": rows}, indent=2))
