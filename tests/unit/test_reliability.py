import asyncio

from repoaudit.acquisition import DiskText, Snapshot
from repoaudit.analysis import analyze
from repoaudit.codeql_runner import run_codeql
from repoaudit.config import Config
from repoaudit.models import Check, Report
from repoaudit.orchestrator import audit
from repoaudit.scanners import diagnostic


def test_over_budget_continues_and_spools():
    snapshot = Snapshot("test", text_budget=(9 << 20) + 1)
    for i in range(9):
        snapshot.add(str(i), b"x" * (1 << 20))
    assert isinstance(snapshot.files, DiskText)
    try:
        snapshot.add("large", b"yy")
        snapshot.add("tail", b"z")
        assert snapshot.files["0"] == "x" * (1 << 20)
        assert snapshot.files["tail"] == "z"
        assert snapshot.skipped == {"large": "text budget exceeded"}
        assert snapshot.size == snapshot.text_budget
    finally:
        snapshot.files.stream.close()


def test_partial_report_after_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("REPOAUDIT_HOME", str(tmp_path / "state"))
    root = (tmp_path / "source").resolve()
    root.mkdir()
    for name in ("a.txt", "b.txt"):
        (root / name).write_text("x" * (1 << 20))
    r = asyncio.run(
        audit(str(root), None, "quick", True, True, Config(text_budget_mib=1))
    )
    assert r.inventory["text_files"] == 1
    assert list(r.skipped_files.values()) == ["text budget exceeded"]
    assert r.scan_outcome in {"INCOMPLETE", "ERROR"}
    assert r.metadata["text_budget"]["omitted_files"] == 1


def test_fair_entry_scheduling():
    files = {
        f"src/{i}.js": f"function answer{i}() {{ return true; }}" for i in range(101)
    }
    r = analyze(Snapshot("static", files=files), "deep")
    assert r.inventory["ir_functions"] >= len(files)
    assert r.inventory["ir_analyzed"] == r.inventory["ir_functions"]


def test_no_source_preflight_preserves_unknowns():
    for omitted, expected in [
        ({}, "NOT_APPLICABLE"),
        ({"lost.ts": "oversize"}, "SKIPPED"),
    ]:
        r = Report(
            repository="fixture", commit_sha="", revision_kind="local", configuration={}
        )
        run_codeql(
            Snapshot("fixture", files={"project.py": "pass"}, skipped=omitted), r, 1
        )
        assert r.checks[0].outcome == expected
        assert r.metadata["codeql_execution"]["stage_exit_codes"] == {}
    assert (
        diagnostic(b"No package sources found, --help for usage information.\n")[0]
        == "NO_PACKAGE_SOURCES"
    )
    assert (
        diagnostic(
            b"permission denied\nNo package sources found, --help for usage information."
        )[0]
        == "PERMISSION_DENIED"
    )
    assert (
        Check(name="gitleaks", status="FAILED", failure_kind="TIMEOUT").outcome
        == "TIMEOUT"
    )


def test_local_inventory_gap_has_unknown_denominator(tmp_path, monkeypatch):
    from repoaudit import acquisition

    monkeypatch.setattr(acquisition, "MAX_FILES", 1)
    monkeypatch.setenv("REPOAUDIT_HOME", str(tmp_path / "state"))
    root = (tmp_path / "source").resolve()
    root.mkdir()
    for n in ("a.py", "b.py"):
        (root / n).write_text("a = 1")
    r = asyncio.run(audit(str(root), None, "quick", True, True, Config()))
    assert r.coverage["inventory"].total is None
    assert r.coverage["inventory"].analyzed == 1
    assert r.coverage["acquisition"].status == "PARTIAL"
    assert r.scan_outcome == "INCOMPLETE"


def test_scanner_failure_keeps_legacy_status():

    check = Check(
        name="CodeQL",
        status="FAILED",
        failure_kind="DATABASE_CREATE_FAILED",
        exit_code=32,
        failure_reason="NO_SOURCE_EXTRACTED",
    )
    assert check.outcome == "FAILED" and check.incomplete_execution


def test_advisory_scope_and_malformed_optional_provenance():
    from repoaudit.models import Advisory, Evidence, Finding

    evidence = Evidence(
        file="docs/package-lock.json", line=1, digest="digest", indicator="version"
    )
    advisory = Advisory(
        scanner="osv-scanner",
        id="GHSA-example",
        package="lib",
        version="1",
        native_severity="HIGH",
        severity="HIGH",
        provenance={"scanner_record": {"database_specific": {"cwe_ids": 17}}},
    )
    finding = Finding(
        id="advisory",
        category="Known Vulnerability",
        title="Version match",
        evidence=evidence,
        severity="HIGH",
        confidence="MEDIUM",
        recommendation="Review",
        advisories=[advisory],
    )
    assert finding.finding_class == "Dependency Vulnerability"
    assert finding.evidence_scope == "Documentation"
    advisory.aliases.append("MAL-2026-example")
    assert finding.finding_class == "Malicious Dependency"
    assert finding.severity == "HIGH" and finding.evidence == evidence


def test_bounded_scanner_timeouts():
    import pytest
    from pydantic import ValidationError

    assert Config().scanner_parallelism == 1
    assert Config().scanner_timeouts == {"gitleaks": 180, "scorecard": 90}
    assert (
        Config(scanner_parallelism=6, scanner_timeouts={"syft": 1}).scanner_parallelism
        == 6
    )
    manual = Config(scanner_timeouts={"scorecard": 12})
    assert manual.scanner_timeouts == {"scorecard": 12}
    assert Config().scanner_timeouts["scorecard"] == 90
    for invalid in ({"other": 30}, {"syft": 181}, {"syft": 0}, {"syft": True}):
        with pytest.raises(ValidationError):
            Config(scanner_timeouts=invalid)


def test_adapter_timeout_receipt_has_no_clean_exit(monkeypatch):
    import repoaudit.scanners as adapters

    async def capture(args, timeout):
        if "run" in args:
            assert timeout == 7
            raise TimeoutError
        return 0, b""

    monkeypatch.setattr(adapters, "capture", capture)
    monkeypatch.setattr(adapters.shutil, "which", lambda _: "/usr/bin/docker")
    snapshot = Snapshot("fixture", files={"file.txt": "sample"})
    report = analyze(snapshot, "standard")
    config = Config(
        scanner_timeouts={"gitleaks": 7},
        scanner_images={"gitleaks": "gitleaks@sha256:" + "a" * 64},
    )
    asyncio.run(adapters.scanners(snapshot, report, config, True))
    check = next(c for c in report.checks if c.name == "gitleaks")
    assert (
        check.status == "FAILED"
        and check.outcome == "TIMEOUT"
        and check.exit_code is None
    )
    receipt = report.metadata["scanner_attempts"]["gitleaks"]
    assert receipt["check"] == check.model_dump() and receipt["cleanup_exit_code"] == 0


def test_cli_deadline_distinct_from_scanner_timeout():
    import signal

    import pytest

    from repoaudit.cli import AuditDeadlineExceeded, deadline

    with pytest.raises(AuditDeadlineExceeded), deadline():
        try:
            signal.raise_signal(signal.SIGALRM)
        except TimeoutError:
            pytest.fail("Scanner swallowed the process deadline")
