"""Revalidate earlier analyst annotations against the pinned snapshot after a fresh audit."""

import hashlib
import json
from collections import Counter
from pathlib import Path

from repoaudit.acquisition import acquire
from repoaudit.models import Evidence, Report
from repoaudit.reporting import render


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "docs"
    old = Report.model_validate_json((root / "v0.2/navop.json").read_bytes())
    new = Report.model_validate_json((root / "hardening/navop.json").read_bytes())
    sha = "b8b0c3e3614da0b5e18b6deefea678602cb1794b"
    if not (
        old.commit_sha == new.commit_sha == sha
        and new.repository == old.repository == "https://github.com/feigeCode/navop"
    ):
        raise ValueError("snapshot mismatch")
    s = acquire(new.repository, sha, False)
    if s.commit != sha:
        raise ValueError("unexpected revision")

    def verify(e: Evidence) -> None:
        line = s.files[e.file].split("\n")[e.line - 1].rstrip("\r")
        if e.digest != hashlib.sha256(line.encode()).hexdigest():
            raise ValueError("stale evidence")

    review = old.metadata["analyst_review"]
    if not isinstance(review, dict):
        raise TypeError("missing review")
    for f in old.findings:
        if f.id in review["manual_finding_ids"]:
            verify(f.evidence)
            if not any(x.id == f.id for x in new.findings):
                new.findings.append(f)
    for flow in old.flows:
        if {
            "source": flow.source.model_dump(),
            "sink": flow.sink.model_dump() if flow.sink else None,
        } in review["manual_flows"]:
            for e in flow.path:
                verify(e)
            if flow not in new.flows:
                new.flows.append(flow)
    new.metadata["analyst_review"] = {
        "method": "Prior analyst evidence revalidated at the identical commit",
        "manual_flows": review["manual_flows"],
        "manual_finding_ids": review["manual_finding_ids"],
    }
    original = json.loads((root / "v0.2/original-clues.json").read_bytes())
    ledger = []
    for entry in original:
        verify(Evidence(**entry, indicator="baseline"))
        matches = [
            x
            for x in new.flows
            if (x.source.file, x.source.line, x.source.digest)
            == (entry["file"], entry["line"], entry["digest"])
        ]
        ledger.append(
            {
                "file": entry["file"],
                "line": entry["line"],
                "digest": entry["digest"],
                "paths": [x.verification for x in matches],
            }
        )
    (root / "hardening/original-clues.json").write_text(
        json.dumps(ledger, indent=2) + "\n"
    )
    new.metadata["semantic_accuracy"] = "NOT_VERIFIED"
    for fmt in ("html", "json"):
        (root / f"hardening/navop.{fmt}").write_text(render(new, fmt) + "\n")
    print(len(ledger), Counter(x.verification for x in new.flows))


if __name__ == "__main__":
    main()
