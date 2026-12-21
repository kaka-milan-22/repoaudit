"""Pin the published measurements to the checked-in harness and fixture labels."""

import hashlib
import json
from pathlib import Path

from repoaudit.acquisition import Snapshot, snapshot_commit
from repoaudit.scanners import CATALOG
from repoaudit.semgrep_policy import provenance

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/v0.3.0"


def test_acceptance_measurements(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import acceptance_benchmark as bench
    from detection_benchmark import metrics

    doc = json.loads((EVIDENCE / "benchmarks.json").read_bytes())
    # The snapshot includes the v0.3.0 analysis.py implementation.
    assert (
        doc["rule_version"]
        == "e5d3ad8161029c84201896092ebf71cdbdbf6dcc72ea94e32a67ef15cab638a2"
    )
    assert (
        doc["harness_sha256"]
        == hashlib.sha256(Path(bench.__file__).read_bytes()).hexdigest()
    )
    assert doc["paired"]["0.3.0"]["policy_sha256"] == provenance()["sha256"]
    s = Snapshot("fixture")
    for path, body in bench.examples().items():
        s.add(path, body.encode())
    labels = []
    for row in doc["paired"].values():
        assert row["commit"] == snapshot_commit(s.files)
        assert (
            row["catalog_sha256"]
            == hashlib.sha256(json.dumps(CATALOG, sort_keys=True).encode()).hexdigest()
        )
        assert (
            row["database_metadata_sha256"]
            == hashlib.sha256(
                json.dumps(doc["databases"], sort_keys=True).encode()
            ).hexdigest()
        )
        assert row["ai_requests"] == 0
        assert set(row["adapters"]) == set(CATALOG)
        assert all(
            a["outcome"] in {"PASS", "FINDINGS"} for a in row["adapters"].values()
        )
        groups = row["cases"]
        groups["combined"] = [case for subset in groups.values() for case in subset]
        labels.append(sorted((c["label"], c["expected"]) for c in groups["combined"]))
        for name, cases in groups.items():
            for k, value in metrics(cases).items():
                assert row["metrics"][name][k] == value
    assert labels[0] == labels[1]
    assert len(labels[0]) == len(set(labels[0])) == 27


def test_paired_ir_corpus_hashes():
    doc = json.loads((EVIDENCE / "benchmarks.json").read_bytes())
    for name, file in {
        "development": "corpus.json",
        "independent": "holdout.json",
        "credentials": "credential-holdout.json",
        "ir-v030": "ir-v030.json",
    }.items():
        raw = (ROOT / "tests/fixtures/deep" / file).read_bytes()
        for record in doc["sets"][name].values():
            assert record["corpus_sha256"] == hashlib.sha256(raw).hexdigest()
