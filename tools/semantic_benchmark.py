"""Evaluate an explicitly selected, preloaded loopback chat model on inert evidence."""

import argparse
import asyncio
import hashlib
import json
import time
from pathlib import Path

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze, evidence
from repoaudit.config import Config
from repoaudit.models import Finding
from repoaudit.providers import review


async def evaluate(
    config: Config, start_case: int = 0, stop_case: int = 9
) -> dict[str, object]:
    if not config.allow_send or not (
        config.provider == "ollama"
        or (
            config.provider == "openai"
            and config.endpoint == "https://api.openai.com/v1/chat/completions"
        )
    ):
        raise ValueError("requires an explicitly authorized endpoint")
    cases = json.loads(
        (
            Path(__file__).resolve().parents[1] / "tests/fixtures/deep/semantic.json"
        ).read_bytes()
    )
    records = []
    for case in cases[start_case:stop_case]:
        source = case["source"]
        s = Snapshot(
            "synthetic",
            commit=hashlib.sha256(source.encode()).hexdigest(),
            files={"case.py": source},
        )
        r = analyze(s, "standard")
        line = case["line"]
        r.findings = [
            Finding(
                id="REVIEW",
                title="Review sensitive operation",
                category="Privacy",
                severity="MEDIUM",
                confidence="UNVERIFIED",
                evidence=evidence(
                    "case.py", line, source.splitlines()[line - 1], "review candidate"
                ),
                recommendation="Inspect source",
            )
        ]
        start = time.monotonic()
        await review(s, r, config, True)
        response = next(iter(r.semantic_reviews), {})
        prediction = (
            response.get("classification")
            if response.get("evidence_validation") == "SOURCE_CITATIONS_ONLY"
            else None
        )
        records.append(
            {
                "case": case["case"],
                "expected": case["label"],
                "prediction": prediction,
                "evidence_validated": prediction is not None,
                "validated_review": response,
                "seconds": time.monotonic() - start,
                "budget": r.metadata.get("llm_usage"),
            }
        )
    return {
        "model": config.model,
        "endpoint": config.endpoint,
        "cases": records,
        "exact_matches": sum(x["prediction"] == x["expected"] for x in records),
        "total": len(records),
        "per_class": {
            label: {
                "FP": sum(
                    x["prediction"] == label and x["expected"] != label for x in records
                ),
                "FN": sum(
                    x["expected"] == label and x["prediction"] != label for x in records
                ),
            }
            for label in sorted({x["expected"] for x in records})
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--endpoint", required=True)
    args = parser.parse_args()
    config = Config(
        provider="ollama",
        allow_send=True,
        model=args.model,
        endpoint=args.endpoint,
        max_tokens=1400,
    )
    print(json.dumps(asyncio.run(evaluate(config)), indent=2))
