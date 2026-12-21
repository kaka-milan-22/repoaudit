"""Offline policy comparison on fixed inert inputs. Never import or run a sample."""

import argparse
import ast
import asyncio
import hashlib
import json
import shutil
import statistics
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from repoaudit.acquisition import external_tool
from repoaudit.docker_host import docker_host
from repoaudit.scanners import ADAPTERS, CATALOG, ERR, capture
from repoaudit.semgrep_policy import policy_bytes, provenance, rule_info

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests/fixtures/semgrep"
PIN = CATALOG["semgrep"]
ARGS = next(a.args for a in ADAPTERS if a.name == "semgrep")
LEGACY_SHA256 = "880e1f59165fae050272f83204e03657cb3041948881798e542f788d5841d4e4"
EXTENSIONS = {"py", "go", "js", "ts", "rs"}


@dataclass(frozen=True)
class Sample:
    cohort: str
    rule: str
    text: str
    line: int
    positive: bool


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def baseline(checkout: Path | None) -> bytes:
    legacy = (DATA / "v0211.yaml").read_bytes()
    if sha(legacy) != LEGACY_SHA256:
        raise ValueError("Legacy policy pin mismatch")
    if checkout is not None:
        source = (checkout / "src/repoaudit/scanners.py").read_bytes()
        if sha(source) != rule_info("dynamic-evaluation").source_sha256:
            raise ValueError("Legacy source pin mismatch")
        if (
            json.loads((checkout / "src/repoaudit/scanner-lock.json").read_bytes())[
                "semgrep"
            ]
            != PIN
        ):
            raise ValueError("Legacy image pin mismatch")
        if not any(
            isinstance(node, ast.Constant) and node.value == legacy.decode()
            for node in ast.walk(ast.parse(source))
        ):
            raise ValueError("Legacy policy literal missing")
    return legacy


def corpus(*, include_variants: bool = False) -> dict[str, Sample]:
    samples = {}
    cohorts = ["cases", "boundaries"]
    if include_variants:
        cohorts.append("variants")
    for cohort in cohorts:
        for i, pair in enumerate(json.loads((DATA / f"{cohort}.json").read_bytes())):
            rule = rule_info(pair["rule"]).id
            for ext in pair["extensions"]:
                if ext not in EXTENSIONS:
                    raise ValueError("Unknown fixture extension")
                for key in ("positive", "negative"):
                    name = f"{cohort}_{i:02d}_{key}.{ext}"
                    samples[name] = Sample(
                        cohort, rule, pair[key] + "\n", pair["line"], key == "positive"
                    )
    return samples


def score(samples: dict[str, Sample], obj: dict[str, Any]) -> dict[str, Any]:
    if obj["version"] != PIN["version"] or obj["errors"] != []:
        raise ValueError("Engine mismatch or incomplete Semgrep run")
    scanned = {path.removeprefix("/scan/") for path in obj["paths"]["scanned"]}
    if not scanned <= samples.keys():
        raise ValueError("Unexpected target")
    hits = set()
    for row in obj["results"]:
        path = row["path"].removeprefix("/scan/")
        rule = rule_info(row["check_id"]).id
        line = row["start"]["line"]
        if (
            path not in scanned
            or type(line) is not int
            or not 1 <= line <= len(samples[path].text.splitlines())
        ):
            raise ValueError("Invalid evidence location")
        hits.add((path, rule, line))
    result: dict[str, Any] = {"scanned": len(scanned), "matches": len(hits)}
    for cohort in ("cases", "boundaries"):
        counts = dict.fromkeys(
            ("TP", "FP", "TN", "FN", "unscanned_positive", "unscanned_negative"), 0
        )
        errors = []
        for name, sample in samples.items():
            if sample.cohort != cohort:
                continue
            if name not in scanned:
                counts[
                    "unscanned_positive" if sample.positive else "unscanned_negative"
                ] += 1
                continue
            match = (name, sample.rule, sample.line) in hits
            label = (
                ("TP" if match else "FN")
                if sample.positive
                else ("FP" if match else "TN")
            )
            counts[label] += 1
            if label in ("FP", "FN"):
                errors.append(f"{label} {name}")
        result[cohort] = {**counts, "errors": errors}
    result["unexpected"] = sorted(
        f"{name}:{line} {rule}"
        for name, rule, line in hits
        if (rule, line) != (samples[name].rule, samples[name].line)
    )
    return result


async def run(
    docker: list[str], root: Path, policy: bytes, samples: dict[str, Sample]
) -> dict[str, Any]:
    (root / "policy/semgrep.yaml").write_bytes(policy)
    name = "repoaudit-semgrep-" + uuid.uuid4().hex
    command = [
        *docker,
        "run",
        "--rm",
        "--pull=never",
        "--name",
        name,
        "--network=none",
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=1g",
        "--cpus=1",
        "--pids-limit=64",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,mode=1777,size=128m",
        "-e",
        "HOME=/tmp",
        "-e",
        "SEMGREP_SETTINGS_FILE=/tmp/settings.yml",
        "-w",
        "/tmp",
        "-v",
        f"{root}/scan:/scan:ro",
        "-v",
        f"{root}/policy:/policy:ro",
        "--entrypoint",
        "semgrep",
        PIN["image"],
        ARGS[0],
        "--verbose",
        "--x-ignore-semgrepignore-files",
        "--time",
        *ARGS[1:],
    ]
    start = time.monotonic()
    try:
        code, out = await capture(command, 60)
    except BaseException:
        await capture([*docker, "rm", "-f", name], 10)
        raise
    elapsed = time.monotonic() - start
    if code:
        raise RuntimeError(f"Semgrep exited {code} ({ERR.get()[0]})")
    obj = json.loads(out)
    timing = obj["time"]
    return {
        "score": score(samples, obj),
        "cost": {
            "wall_seconds": round(elapsed, 4),
            "core_seconds": round(timing["profiling_times"]["core_time"], 4),
            "max_memory_bytes": timing["max_memory_bytes"],
            "scanned_bytes": timing["total_bytes"],
            "active_rules": len(timing["rules"]),
            "stdout_bytes": len(out),
        },
    }


async def benchmark(repeats: int, checkout: Path | None) -> dict[str, Any]:
    cli = external_tool(shutil.which("docker"), str(ROOT))
    if not cli:
        raise RuntimeError("Trusted Docker CLI required")
    policies = {"v0.2.11": baseline(checkout), "candidate": policy_bytes()}
    samples = corpus()
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        for folder in ("scan", "policy", "config"):
            (root / folder).mkdir()
        for path, sample in samples.items():
            (root / "scan" / path).write_text(sample.text)
        docker = [cli, docker_host(), "--config", str(root / "config")]
        for i in range(repeats):
            for arm in list(policies) if i % 2 == 0 else reversed(policies):
                result = await run(docker, root, policies[arm], samples)
                candidate = arm == "candidate"
                expected_files = (
                    len(samples)
                    if candidate
                    else sum(p.endswith(".py") for p in samples)
                )
                expected_rules = provenance()["rule_count"] if candidate else 1
                if (
                    result["score"]["scanned"] != expected_files
                    or result["cost"]["active_rules"] != expected_rules
                ):
                    raise RuntimeError("Unexpected fixture or rule coverage")
                record = results.setdefault(
                    arm,
                    {
                        "sha256": sha(policies[arm]),
                        "score": result["score"],
                        "runs": [],
                    },
                )
                if record["score"] != result["score"]:
                    raise RuntimeError("Unstable results across repeated runs")
                record["runs"].append(result["cost"])
    for record in results.values():
        record["median"] = {
            k: statistics.median(r[k] for r in record["runs"])
            for k in record["runs"][0]
        }
    return {
        "engine": PIN,
        "policy_version": provenance()["version"],
        "manifest_sha256": provenance()["manifest_sha256"],
        "baseline_source_verified": checkout is not None,
        "fixtures": {
            file: sha((DATA / file).read_bytes())
            for file in ("cases.json", "boundaries.json")
        },
        "samples": len(samples),
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, choices=range(1, 21))
    parser.add_argument(
        "--baseline", type=Path, help="Also verify the original v0.2.11 source and lock"
    )
    args = parser.parse_args()
    print(json.dumps(asyncio.run(benchmark(args.runs, args.baseline)), indent=2))
