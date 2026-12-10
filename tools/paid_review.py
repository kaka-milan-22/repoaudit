"""Explicit OpenAI benchmark run. One sequential request per case, including retries (disabled)."""

import argparse
import asyncio
import json
import os
import time
from pathlib import Path

from semantic_benchmark import evaluate

from repoaudit.acquisition import acquire
from repoaudit.config import Config
from repoaudit.models import Finding, Report
from repoaudit.providers import review
from repoaudit.reporting import render

OUT = Path(__file__).resolve().parents[1] / "docs/hardening"
MODEL = "gpt-4.1-mini-2025-04-14"
UNIT_USD = 0.05
MAX_CASES = 17
# Reserve every slot before starting; a crashed request keeps its reservation.
assert UNIT_USD * MAX_CASES <= 5


def config() -> Config:
    return Config(
        provider="openai",
        model=MODEL,
        endpoint="https://api.openai.com/v1/chat/completions",
        allow_send=True,
        max_tokens=1400,
        token_budget=16000,
        max_input_tokens=14000,
        concurrency=1,
        retries=0,
        max_requests=1,
        candidates=1,
        cost_budget_usd=UNIT_USD,
        input_usd_per_million=0.4,
        output_usd_per_million=1.6,
        timeout=60,
    )


async def main(stage: str) -> None:
    if not os.getenv("OPENAI_API_KEY"):
        raise ValueError("OPENAI_API_KEY unavailable")
    marker = OUT / ("budget-" + stage + ".json")
    with marker.open("x") as f:
        json.dump(
            {
                "reserved_usd": {
                    "pilot": 2,
                    "calibration": 2,
                    "protocol": 2,
                    "schema_check": 1,
                    "benchmark": 7,
                    "navop": 3,
                }[stage]
                * UNIT_USD,
                "max_requests_per_slot": 1,
                "retries": 0,
                "concurrency": 1,
            },
            f,
        )
    c = config()
    if stage != "navop":
        result = await evaluate(
            c,
            0 if stage in {"pilot", "calibration", "protocol", "schema_check"} else 2,
            1
            if stage == "schema_check"
            else 2
            if stage in {"pilot", "calibration", "protocol"}
            else 9,
        )
        (OUT / (stage + "-semantic.json")).write_text(
            json.dumps(result, indent=2) + "\n"
        )
        print(result["exact_matches"], result["total"])
        return
    r = Report.model_validate_json((OUT / "navop.json").read_bytes())
    s = acquire(r.repository, r.commit_sha, False)
    targets = [f for f in r.findings if f.id == "RA-REVIEW-LOG"]
    for flow in r.flows:
        if flow.sink and flow.status == "inferred" and len(targets) < 3:
            targets.append(
                Finding(
                    id="review-path",
                    severity="MEDIUM",
                    category="Privacy",
                    confidence="MEDIUM",
                    title="Review static path to " + flow.sink.indicator,
                    evidence=flow.sink,
                    recommendation="Evaluate purpose and destination.",
                )
            )
    results = []
    for candidate in targets:
        sub = r.model_copy(deep=True)
        sub.findings = [candidate]
        sub.semantic_reviews = []
        start = time.monotonic()
        await review(s, sub, c, True)
        r.semantic_reviews.extend(sub.semantic_reviews)
        results.append(
            {
                "id": candidate.id,
                "file": candidate.evidence.file,
                "line": candidate.evidence.line,
                "seconds": time.monotonic() - start,
                "usage": sub.metadata["llm_usage"],
                "check": sub.checks[-1].model_dump(),
            }
        )
    r.configuration.update(
        no_ai=False,
        provider="openai",
        model=MODEL,
        endpoint=c.endpoint,
        allow_send=True,
    )
    from repoaudit.coverage import finalize
    from repoaudit.models import Check

    r.checks = [x for x in r.checks if x.name != "semantic"]
    validated = sum(
        x.get("evidence_validation") == "SOURCE_CITATIONS_ONLY"
        for x in r.semantic_reviews
    )
    r.checks.append(
        Check(
            name="semantic",
            status="PASS" if validated == len(targets) else "FAILED",
            detail=f"{validated}/{len(targets)} selected annotations passed citation checks",
        )
    )
    r.metadata["semantic_experiment"] = results
    r.metadata["semantic_accuracy"] = (
        "See independent labeled benchmark; Navop intent and real-world false negatives unknown."
    )
    finalize(r)
    for fmt in ("json", "html"):
        (OUT / f"navop-with-ai.{fmt}").write_text(render(r, fmt) + "\n")
    print("validated", validated, "of", len(targets))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "stage",
        choices=(
            "pilot",
            "calibration",
            "protocol",
            "schema_check",
            "benchmark",
            "navop",
        ),
    )
    asyncio.run(main(parser.parse_args().stage))
