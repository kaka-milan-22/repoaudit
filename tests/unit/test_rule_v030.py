"""Inert text only. Locations must survive repeated lines, cache state and limits."""

import hashlib
import json
from contextlib import closing

import pytest

from repoaudit import decoding, rule_matches
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.coverage import finalize
from repoaudit.storage import connect, rule_cache


@pytest.mark.parametrize("level", ["quick", "standard", "deep"])
def test_repeated_line_and_unicode_columns(level):
    text = "é = 0; eval(1); eval(2)\r\neval(1)\r\n\r\neval(1)"
    r = analyze(Snapshot("synthetic", files={"x.py": text}), level)
    hits = [f.evidence for f in r.findings if f.id == "RA-EXEC"]
    assert [(e.line, e.column) for e in hits] == [(1, 8), (1, 17), (2, 1), (4, 1)]
    assert hits[0].digest == hits[1].digest
    assert hits[2].digest == hits[3].digest
    for e in hits:
        line = text.splitlines()[e.line - 1]
        assert line[e.column - 1 :].startswith("eval(")
        assert e.digest == hashlib.sha256(line.encode()).hexdigest()


def test_only_effective_install_entries():
    text = (
        '{"dependencies":{"install":"1"}, "scripts":{"prepare":"old"},'
        '\n"scripts":{"preinstall":"old","preinstall":null,"install":"old",'
        '\n"postinstall":"a","install":"b","pre\\u0070ublish":"c"}}'
    )
    r = analyze(Snapshot("synthetic", files={"package.json": text}), "quick")
    entries = [f.evidence for f in r.findings if f.id == "RA-LIFECYCLE"]
    assert [(e.line, e.column) for e in entries] == [(3, 1), (3, 19), (3, 33)]
    assert len(r.changes["install_scripts"]) == 3


def test_go_declarations_do_not_consume_slots(monkeypatch):
    monkeypatch.setattr(rule_matches, "PER_RULE_FILE", 2)
    text = """package crontab
import ("á/LaunchAgents"; "b/LaunchDaemons")
import "sample/authorized_keys"
var a = "crontab"
var b = "LaunchAgents"
"""
    r = analyze(Snapshot("synthetic", files={"x.go": text}), "quick")
    assert [f.evidence.line for f in r.findings if f.id == "RA-PERSIST"] == [4, 5]
    assert not r.metadata["rule_truncations"]


def test_each_decoder_has_its_own_consumer(monkeypatch):
    parse = decoding.parser
    calls = []

    def track(ext):
        calls.append(ext)
        return parse(ext)

    monkeypatch.setattr(decoding, "parser", track)
    text = "'é'; JSON.parse(atob(x)); eval(atob(y));\nunknown(atob(z))"
    r = analyze(Snapshot("synthetic", files={"x.js": text}), "quick")
    assert calls == [".js"]
    assert [f.classification_basis for f in r.findings if f.id == "RA-OBF"] == [
        "SERIALIZATION",
        "OBFUSCATED_EXECUTABLE_PAYLOAD",
        "UNKNOWN",
    ]


def test_complete_index_survives_cold_warm_and_corrupted_cache():
    s = Snapshot("synthetic", files={"x.py": "eval(1)\n" * 200})
    settings = {"level": "quick"}
    with rule_cache(s, settings) as cache:
        cold = analyze(s, "quick", cache)
        digest, rows = next(iter(cache.items()))
    assert len(rows) == 200
    with rule_cache(s, settings) as cache:
        assert cache[digest] == rows
        assert analyze(s, "quick", cache).findings == cold.findings
    for forged in (
        [],
        rows[-1:],
        list(reversed(rows)),
        rows[:-1] + rows[:1],
        [["RA-EXEC", False]],
        [["RA-EXEC", 1 << 80]],
        [{"unexpected": "structure"}],
    ):
        with closing(connect()) as db, db:
            db.execute("UPDATE rule_cache SET offsets=?", (json.dumps(forged),))
        with rule_cache(s, settings) as cache:
            assert analyze(s, "quick", cache).findings == cold.findings
        with rule_cache(s, settings) as cache:
            assert cache[digest] == rows
    with closing(connect()) as db, db:
        db.execute("UPDATE rule_cache SET offsets=CAST(x'ff' AS TEXT)")
    with rule_cache(s, settings) as cache:
        assert analyze(s, "quick", cache).findings == cold.findings


def test_malformed_in_memory_cache_cannot_change_locations():
    s = Snapshot("synthetic", files={"x.py": "eval(1)"})
    cache = {}
    cold = analyze(s, "quick", cache)
    digest = next(iter(cache))
    for forged in ([["RA-EXEC", 0]], [("RA-EXEC", 0.0)], [("RA-EXEC", False)]):
        cache[digest] = forged
        assert analyze(s, "quick", cache).findings == cold.findings
        assert type(cache[digest][0]) is tuple and type(cache[digest][0][1]) is int


def test_per_file_and_global_limits_cannot_hide_omissions(monkeypatch):
    monkeypatch.setattr(rule_matches, "PER_RULE_FILE", 2)
    monkeypatch.setattr(rule_matches, "PER_FILE", 3)
    monkeypatch.setattr(rule_matches, "PER_SCAN", 4)
    monkeypatch.setattr(rule_matches, "DETAIL_LIMIT", 3)
    files = {
        "a.py": "eval(1); eval(2); verify=False; verify=False",
        "b.py": "eval(1)\neval(2)",
        "c.py": "verify=False",
        "d.py": "eval(1)",
        "e.py": "pass",
    }
    cache = {}
    s = Snapshot("synthetic", files=files)
    r = analyze(s, "quick", cache)
    warm = analyze(s, "quick", cache)
    assert r.findings == warm.findings
    assert r.metadata == warm.metadata
    assert [f.id for f in r.findings] == ["RA-EXEC", "RA-TLS", "RA-TLS", "RA-EXEC"]
    assert r.metadata["rule_match_limits"]["omitted_matches"] == 4
    assert r.metadata["rule_match_limits"]["omitted_detail_rows"] == 1
    assert [row["reason"] for row in r.metadata["rule_truncations"]] == [
        "PER_FILE",
        "PER_SCAN",
        "PER_SCAN",
    ]
    for name in ("a.py", "b.py", "c.py", "d.py"):
        row = r.metadata["static_rule_files"][name]
        assert row["status"] == "BUDGET_EXHAUSTED" and "1 " in row["reason"]
    check = next(c for c in r.checks if c.name == "rules")
    assert check.status == "FAILED" and check.failure_reason == "RULE_MATCH_LIMIT"
    finalize(r)
    coverage = r.coverage["static_rules"]
    assert (coverage.analyzed, coverage.budget_exhausted) == (1, 4)
    assert r.assessment["audit_completeness"] == "INCOMPLETE"


def test_dense_megabyte_hashes_the_line_once(monkeypatch):
    # Deterministic work bound independent of CI clock speed.
    original = hashlib.sha256
    sizes = []

    def track(data):
        sizes.append(len(data))
        return original(data)

    monkeypatch.setattr(rule_matches.hashlib, "sha256", track)
    source = "eval(1);" * 131072
    s = Snapshot("synthetic")
    s.add("dense.py", source.encode())
    r = analyze(s, "quick")
    assert len(r.findings) == rule_matches.PER_RULE_FILE
    assert sizes.count(1 << 20) == 2  # acquisition and evidence
    assert r.metadata["rule_truncations"] == [
        {
            "file": "dense.py",
            "rule": "RA-EXEC",
            "reason": "PER_RULE_FILE",
            "omitted_matches": 131072 - rule_matches.PER_RULE_FILE,
            "first_omitted_offset": 8 * rule_matches.PER_RULE_FILE,
        }
    ]


def test_sparse_megabyte_advances_instead_of_rescanning_prefixes():
    class MeteredText(str):
        visited = 0

        def count(self, sub, start=0, end=None):
            self.visited += (len(self) if end is None else end) - start
            return super().count(sub, start, end)

    text = MeteredText(("a" * 8183 + " eval(1)\n") * 128)
    r = analyze(Snapshot("synthetic", files={"x.py": text}), "quick")
    assert len(r.findings) == 128
    assert [(f.evidence.line, f.evidence.column) for f in r.findings] == [
        (line, 8185) for line in range(1, 129)
    ]
    assert text.visited <= 2 * len(text)
    assert r.metadata["rule_match_limits"]["omitted_matches"] == 0


def test_later_startup_read_has_only_a_matching_redacted_write():
    from repoaudit.providers import context

    source = """echo hidden_a > "$HOME/.zshrc"
export HOME="$fixture"
echo hidden_b > "${HOME}/.zshrc"
echo hidden_c > "$HOME/.bashrc"
cmp "$HOME/.zshrc" reference
"""
    s = Snapshot("synthetic", files={"check.sh": source})
    r = analyze(s, "quick")
    read = next(f for f in r.findings if f.id == "RA-PERSIST" and f.evidence.line == 5)
    packet = context(read, s, r)
    writes = [
        e["line"]
        for e in packet["evidence"].values()
        if e["operation"] == "possible earlier startup write"
    ]
    assert writes == [3]
    assert "hidden_" not in json.dumps(packet)


def test_fingerprints_survive_orchestration_and_sarif():
    import asyncio

    from repoaudit.config import Config
    from repoaudit.orchestrator import audit_snapshot
    from repoaudit.reporting import render

    source = 'x("🫐", verify=False); x("🫐", verify=False)\n' * 2
    s = Snapshot("synthetic", files={"x.py": source})
    report = asyncio.run(
        audit_snapshot(s, "quick", True, True, Config(), False, None, None, False)
    )
    hashes = {f.fingerprint for f in report.findings if f.id == "RA-TLS"}
    assert len(hashes) == 4
    assert {
        row["fingerprint"] for row in report.metadata["semantic_admission"]
    } == hashes
    run = json.loads(render(report, "sarif"))["runs"][0]
    assert run["columnKind"] == "unicodeCodePoints"
    rows = [r for r in run["results"] if r["ruleId"] == "RA-TLS"]
    assert {r["partialFingerprints"]["repoaudit/v2"] for r in rows} == hashes
    regions = [r["locations"][0]["physicalLocation"]["region"] for r in rows]
    assert {(r["startLine"], r["startColumn"]) for r in regions} == {
        (1, 8),
        (1, 30),
        (2, 8),
        (2, 30),
    }


def test_exact_limit_is_complete_and_workflow_indicators_are_scoped(monkeypatch):
    monkeypatch.setattr(rule_matches, "PER_RULE_FILE", 2)
    monkeypatch.setattr(rule_matches, "PER_FILE", 2)
    monkeypatch.setattr(rule_matches, "PER_SCAN", 2)
    unpinned = "- uses: example/unit@v1\n"
    text = unpinned + "- uses: example/unit@" + "a" * 40 + "\n" + unpinned
    files = {".github/workflows/demo.yml": text, "sample.yml": text}
    r = analyze(Snapshot("synthetic", files=files), "quick")
    assert [(f.evidence.file, f.evidence.line) for f in r.findings] == [
        (".github/workflows/demo.yml", 1),
        (".github/workflows/demo.yml", 3),
    ]
    assert len(r.changes["pipeline"]) == 2
    assert not r.metadata["rule_truncations"]
    assert r.inventory["rule_files"] == 2
    assert next(c for c in r.checks if c.name == "rules").status == "FINDINGS"
