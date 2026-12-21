"""Paired end-to-end, offline synthetic cases. Run the same script in both environments."""

import asyncio
import hashlib
import json
import resource
import sys
import time
from importlib.metadata import version

from detection_benchmark import metrics

from repoaudit.acquisition import Snapshot, snapshot_commit
from repoaudit.config import Config
from repoaudit.orchestrator import audit_snapshot
from repoaudit.scanners import CATALOG, official_config


def examples():
    token = "ghp_" + "0369CFILORUXadgjmpsvyBEHKNQTWZbehknq"
    return {
        "flags.py": "verify=False\nverify=True\nverify=False\nverify=False; verify=False\n",
        "options.go": "package conf\nvar a = Config{InsecureSkipVerify: true}\nvar b = Config{InsecureSkipVerify: false}\nvar c = Config{InsecureSkipVerify: true}\n",
        "evaluate.py": "eval(value)\nstr(value)\n",
        ".internal/calc.py": "eval(value)\n",
        "semgrep_worker.py": "eval(value)\n",
        "codec.py": "import pickle, json\npickle.loads(value)\njson.loads(value)\n",
        "view.ts": "el.innerHTML = result;\nel.textContent = result;\n",
        "flow.py": 'import os, requests\nvalue = os.getenv("SAMPLE")\nrequests.post("https://example.invalid", data=value)\nrequests.post("https://example.invalid", data="public")\n',
        "log.go": 'package trace\nimport ("log"; "os")\nfunc write() { log.Println(os.Getenv("SAMPLE")) }\nfunc safe() { log.Println("public") }\n',
        "sample.txt": "github_token = " + token + "\n",
        ".inputs/sample.txt": "github_token = " + token + "\n",
        "gitleaks_notes.txt": "github_token = " + token + "\n",
        "empty.txt": "github_token = ''\n",
        "control.txt": "github_token = example\n",
        # Affected and patched versions for GHSA-9hjg-9r4m-mvj7 only.
        "affected/requirements.txt": "requests==2.32.3\n",
        "patched/requirements.txt": "requests==2.32.4\n",
        ".github/workflows/control.yml": "name: fixture\non: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    }


def score(r):
    groups = {}

    def add(group, label, expected, actual):
        groups.setdefault(group, []).append(
            {"label": label, "expected": expected, "detected": actual}
        )

    hits = [*r.findings, *r.capabilities]
    for name, lines in (
        (
            "flags.py",
            [(1, 1, True), (2, 1, False), (3, 1, True), (4, 1, True), (4, 15, True)],
        ),
        ("options.go", [(2, 16, True), (3, 16, False), (4, 16, True)]),
    ):
        for line, column, expected in lines:
            matches = [
                f.evidence
                for f in hits
                if f.id == "RA-TLS"
                and (f.evidence.file, f.evidence.line) == (name, line)
            ]
            # Legacy evidence can credit only the first occurrence of a line.
            actual = any(
                (getattr(e, "column", None) or (1 if name == "flags.py" else 16))
                == column
                for e in matches
            )
            add("rules", f"{name}:{line}:{column}", expected, actual)
    for name, line, rule, expected in [
        ("evaluate.py", 1, "dynamic-evaluation", True),
        ("evaluate.py", 2, "dynamic-evaluation", False),
        (".internal/calc.py", 1, "dynamic-evaluation", True),
        ("semgrep_worker.py", 1, "dynamic-evaluation", True),
        ("codec.py", 2, "unsafe-pickle-load", True),
        ("codec.py", 3, "unsafe-pickle-load", False),
        ("view.ts", 1, "inner-html-dynamic", True),
        ("view.ts", 2, "inner-html-dynamic", False),
    ]:
        add(
            "semgrep",
            f"{name}:{line}:{rule}",
            expected,
            any(
                f.id.startswith("semgrep/")
                and f.id.endswith(rule)
                and (f.evidence.file, f.evidence.line) == (name, line)
                for f in hits
            ),
        )
    for file in ("flow.py", "log.go"):
        for line in (3, 4):
            add(
                "flow",
                f"{file}:2-3" if line == 3 and file == "flow.py" else f"{file}:{line}",
                line == 3,
                any(
                    x.verification == "STATIC_PATH_VERIFIED"
                    and x.source.file == file
                    and x.source.line == (2 if file == "flow.py" else 3)
                    and x.sink
                    and (x.sink.file, x.sink.line) == (file, line)
                    for x in r.flows
                ),
            )
    for file, expected in (
        ("sample.txt", True),
        (".inputs/sample.txt", True),
        ("gitleaks_notes.txt", True),
        ("control.txt", False),
        ("empty.txt", False),
    ):
        add(
            "gitleaks",
            file,
            expected,
            any(f.id.startswith("gitleaks/") and f.evidence.file == file for f in hits),
        )
    for v in ("2.32.3", "2.32.4"):
        detected = any(
            a.package == "requests"
            and a.version == v
            and {"CVE-2024-47081", "GHSA-9hjg-9r4m-mvj7"}.intersection(
                [a.id, *a.aliases]
            )
            for f in hits
            for a in f.advisories
        )
        add(
            "dependencies", f"requests@{v} GHSA-9hjg-9r4m-mvj7", v == "2.32.3", detected
        )
    return groups


def run():
    s = Snapshot("inert-acceptance")
    for name, source in examples().items():
        s.add(name, source.encode())
    s.commit = snapshot_commit(s.files)
    cfg = official_config(Config())
    start = time.monotonic()
    r = asyncio.run(
        audit_snapshot(s, "deep", True, True, cfg, False, None, None, False)
    )
    duration = time.monotonic() - start
    checks = {c.name: c for c in r.checks}
    if any(checks[n].status not in {"PASS", "FINDINGS"} for n in CATALOG):
        raise ValueError({n: (c.status, c.failure_kind) for n, c in checks.items()})
    rows = score(r)
    # This is a system-level detection oracle. A missing output counts as
    # negative here, even if the old policy could not process that language.
    # Report scanner-internal coverage separately from this end-to-end score.
    shared = {
        name: [
            x
            for x in items
            if name != "semgrep" or x["label"].endswith(":dynamic-evaluation")
        ]
        for name, items in rows.items()
    }
    groups = {
        **rows,
        "combined": [x for group in rows.values() for x in group],
        "semgrep_shared": shared["semgrep"],
        "combined_shared": [x for group in shared.values() for x in group],
        "semgrep_added": [x for x in rows["semgrep"] if x not in shared["semgrep"]],
    }
    measurements = {}
    for name, items in groups.items():
        m = metrics(items)
        m.update(fpr=m["FP"] / (m["FP"] + m["TN"]), fnr=m["FN"] / (m["FN"] + m["TP"]))
        measurements[name] = m
    db = {k: r.metadata[k] for k in ("trivy_database", "osv_databases")}
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "engine": version("repoaudit"),
        "commit": s.commit,
        "metrics": measurements,
        "cases": rows,
        "wall_seconds": duration,
        "rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
        "coverage": {
            k: [v.analyzed, v.total]
            for k, v in r.coverage.items()
            if k
            in {"inventory", "language_parser", "static_rules", "sensitive_data_flow"}
        },
        "adapters": {
            n: {"outcome": checks[n].outcome, "seconds": checks[n].duration_seconds}
            for n in CATALOG
        },
        "catalog_sha256": hashlib.sha256(
            json.dumps(CATALOG, sort_keys=True).encode()
        ).hexdigest(),
        "database_metadata_sha256": hashlib.sha256(
            json.dumps(db, sort_keys=True).encode()
        ).hexdigest(),
        "trivy_freshness": r.dependency_assessment["database_freshness"],
        "policy_sha256": r.metadata.get("rule_set_provenance", {})
        .get("semgrep", {})
        .get("sha256"),
        "ai_requests": r.metadata["llm_usage"]["requests_sent"],
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
