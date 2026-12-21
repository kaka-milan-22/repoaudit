"""Synthetic text only. Never import, execute or rebuild the input under review."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from repoaudit import context_filter as context
from repoaudit.models import Evidence, Finding, Report

HTTP = "semgrep/policy.go_injection_rule-ssrf"
SQL = "semgrep/policy.go_sql_rule-concat-sqli"
PICKLE = "semgrep/policy.stelnyx.py.security.unsafe-pickle-load"
YAML = "semgrep/policy.stelnyx.py.security.unsafe-yaml-load"
GO = """package example
import ("net/http"; "net/url"; "strings"; "fmt"; "strconv"; "net")
"""


def _finding(text: str, rule: str, token: str) -> Finding:
    offset = text.index(token)
    line = text.count("\n", 0, offset) + 1
    column = offset - text.rfind("\n", 0, offset)
    return Finding(
        id=rule,
        category="Scanner Finding",
        severity="HIGH",
        confidence="MEDIUM",
        title="Semgrep",
        recommendation="Review",
        evidence=Evidence(
            file="input.go" if rule in {HTTP, SQL} else "input.py",
            line=line,
            column=column,
            indicator="Semgrep",
            digest=hashlib.sha256(text.splitlines()[line - 1].encode()).hexdigest(),
        ),
        classification_basis="Original basis",
        scanner_evidence=[{"tool": "Semgrep", "position": [line, column]}],
        weaknesses=["CWE-918"],
        detection_method="STATIC_RULE",
    )


def _report(*findings: Finding) -> Report:
    return Report(
        repository="synthetic",
        commit_sha="",
        revision_kind="snapshot",
        configuration={},
        findings=list(findings),
    )


def _check(text: str, rule: str, token: str, reason: str | None) -> None:
    f = _finding(text, rule, token)
    original = f.model_copy(deep=True)
    report = _report(f)
    context.apply_context({f.evidence.file: text}, report)
    assert f == original
    if reason is None:
        assert report.findings == [original] and not report.capabilities
        return
    assert not report.findings
    assert report.capabilities == [
        original.model_copy(
            update={"classification_basis": "Original basis · " + reason}
        )
    ]
    metadata = report.metadata["context_filter"]
    assert isinstance(metadata, dict) and metadata["constraints"] == {reason: 1}


def _go(body: str) -> str:
    return GO + "func use(raw, other string) {\n" + body + "\n}\n"


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (
            'http.Post("https://service.invalid", "text/plain", raw)',
            "FIXED_REQUEST_TARGET",
        ),
        (
            'http.DefaultClient.Get("https://service.invalid/?q="+raw)',
            "FIXED_URL_AUTHORITY",
        ),
        (
            'http.NewRequest(raw, "https://service.invalid/p", other)',
            "FIXED_REQUEST_TARGET",
        ),
        (
            'http.NewRequestWithContext(ctx, raw, "https://service.invalid/"+other, nil)',
            "FIXED_URL_AUTHORITY",
        ),
        (
            'http.Get(fmt.Sprintf("https://service.invalid/item/%s",raw))',
            "FIXED_URL_AUTHORITY",
        ),
        (
            'if !strings.HasPrefix(raw, "/") { raw = "/" + raw }; http.Get("https://a.invalid"+raw)',
            "FIXED_URL_AUTHORITY",
        ),
        (
            'm := map[string]string{"p":"https://a.invalid"}; http.Get(m[raw])',
            "FINITE_TARGETS",
        ),
        (
            'm := map[string]bool{"https://a.invalid":true}; if !m[raw] {return}; http.Get(raw)',
            "FINITE_TARGETS",
        ),
        (
            'p, err := url.Parse(raw); if err != nil || p.Hostname() != "a.invalid" {return}; http.Get(raw)',
            "INITIAL_HOST_MATCH",
        ),
        (
            'p, _ := url.Parse(raw); if !strings.HasSuffix(p.Hostname(), ".app.invalid") {return}; http.Get(p.String())',
            None,
        ),
        (
            'p, _ := url.Parse(raw); if !strings.HasSuffix(p.Hostname(), ".co.uk") {return}; http.Get(raw)',
            None,
        ),
        ('http.NewRequest("GET", raw, nil)', None),
        ('http.Get("https://service.invalid"+raw)', None),
        ('http.Get(fmt.Sprintf("https://%s/page",raw))', None),
        ('http.Get(os.Getenv("ENDPOINT"))', None),
        (
            'p,_ := url.Parse(raw); if p.Scheme != "https" {return}; http.Get(p.String())',
            None,
        ),
        (
            'p,_ := url.Parse(raw); if p.Hostname() != "a.invalid" {log()}; http.Get(raw)',
            None,
        ),
        (
            'p,_ := url.Parse(raw); if !strings.HasSuffix(p.Hostname(), "app.invalid") {return}; http.Get(raw)',
            None,
        ),
        (
            'p,_ := url.Parse(raw); if p.Hostname() != "a.invalid" && ok {return}; http.Get(raw)',
            None,
        ),
        (
            'p,_ := url.Parse(raw); if p.Hostname() != "a.invalid" {return}; http.Get(other)',
            None,
        ),
        (
            'p,_ := url.Parse(raw); raw = other; if p.Hostname() != "a.invalid" {return}; http.Get(raw)',
            None,
        ),
        (
            'p,_ := url.Parse(raw); if p.Hostname() != "a.invalid" {return}; p.Host = other; http.Get(p.String())',
            None,
        ),
        (
            'p,_ := url.Parse(raw); change(p); if p.Hostname() != "a.invalid" {return}; http.Get(raw)',
            None,
        ),
        (
            'm := map[string]string{"p":"https://a.invalid"}; alias:=m; alias["p"]=raw; http.Get(m["p"])',
            None,
        ),
        (
            'm := map[string]string{"p":"https://a.invalid"}; mutate(m); http.Get(m[raw])',
            None,
        ),
        (
            'm := map[string]string{"p":"https://a.invalid"}; m[raw]=other; http.Get(m["p"])',
            None,
        ),
        (
            'm := map[string]bool{"https://a.invalid":true}; if !m[raw] { other = "fixed" }; http.Get(raw)',
            None,
        ),
        (
            'if !strings.HasPrefix(other,"/") { raw = "/"+raw }; http.Get("https://a.invalid"+raw)',
            None,
        ),
        ('http := otherClient(); http.Get("https://a.invalid/"+raw)', None),
    ],
)
def test_go_url(body: str, reason: str | None) -> None:
    _check(_go(body), HTTP, "http.", reason)


@pytest.mark.parametrize(
    ("checks", "target", "reason"),
    [
        (
            "if ip == nil { return }; if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {return}",
            "raw",
            "FILTERED_LITERAL_IP",
        ),
        (
            "if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {return}",
            "raw",
            None,
        ),
        ("if ip == nil || ip.IsPrivate() {return}", "raw", None),
        (
            "if ip == nil {return}; if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {return}",
            "other",
            None,
        ),
        (
            "if ip == nil {return}; raw = other; if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {return}",
            "raw",
            None,
        ),
    ],
)
def test_literal_ip(checks: str, target: str, reason: str | None) -> None:
    _check(
        _go(
            "p,_:=url.Parse(raw); ip:=net.ParseIP(p.Hostname()); "
            + checks
            + "; http.Get("
            + target
            + ")"
        ),
        HTTP,
        "http.Get",
        reason,
    )


@pytest.mark.parametrize(
    ("guard", "sink", "reason"),
    [
        ("return", 'http.Get("https://"+ips[0]+"/")', "FINITE_TARGETS"),
        ("return", 'http.Get("https://"+raw+"/")', None),
        ("continue", 'http.Get("https://"+ips[0]+"/")', None),
        ("return", 'ips[0]=other; http.Get("https://"+ips[0]+"/")', None),
        ("return", 'change(ips); http.Get("https://"+ips[0]+"/")', None),
    ],
)
def test_resolved_addresses(guard: str, sink: str, reason: str | None) -> None:
    body = (
        'approved := map[string]bool{"192.0.2.1":true}; ips, _ := net.LookupHost(raw); '
        "for _, ip := range ips { if !approved[ip] {" + guard + "} }; " + sink
    )
    _check(_go(body), HTTP, "http.Get", reason)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ('db.Query("SELECT ?", "%"+raw+"%")', "FIXED_SQL_TEXT"),
        ('db.QueryRowContext(ctx, "SELECT ?", raw)', "FIXED_SQL_TEXT"),
        ('db.ExecContext(ctx, raw, "fixed")', None),
        (
            'n,err:=strconv.Atoi(raw); if err!=nil{return}; db.Query(fmt.Sprintf("SELECT %d", n))',
            "CONSTRAINED_SQL_TEXT",
        ),
        (
            'm:=map[string]bool{"name":true}; if !m[raw]{raw="date"}; db.Query("SELECT "+raw)',
            "FINITE_SQL_TEXT",
        ),
        (
            'm:=map[string]string{"a":"id"}; db.Query("SELECT "+m[raw])',
            "FINITE_SQL_TEXT",
        ),
        (
            'm:=make(map[string]string); m["a"]=raw; db.Query("SELECT "+m["b"])',
            "FIXED_SQL_TEXT",
        ),
        ('if len("abcd")>1 { raw="constant" }; db.Query(raw)', "FIXED_SQL_TEXT"),
        ('m:=make(map[string]string); m["a"]=raw; db.Query("SELECT "+m["a"])', None),
        ('m:=make(map[string]string); m[other]=raw; db.Query("SELECT "+m["b"])', None),
        (
            'm:=map[string]bool{"x":true}; if !m[raw]{return}; raw=other; db.Query("SELECT "+raw)',
            None,
        ),
        (
            'm:=map[string]bool{"x":true}; if !m[other]{return}; db.Query("SELECT "+raw)',
            None,
        ),
        ('if valid(raw) { raw="fixed" }; db.Exec(raw)', None),
        ('q:="fixed"; change(&q); db.Query(q)', None),
        ('len:=custom(); if len("abc")>1 { raw="constant" }; db.Query(raw)', None),
        ('q:="SELECT "; q+=raw; db.Query(q)', None),
        ('db.Query(fmt.Sprintf("SELECT %s", raw))', None),
        ("db.Query(fmt.Sprintf(raw, 1))", None),
    ],
)
def test_go_sql(body: str, reason: str | None) -> None:
    _check(_go(body), SQL, "db.", reason)


@pytest.mark.parametrize(
    ("writes", "reason"),
    [
        ('r.Key="fixed"', "FIXED_SQL_TEXT"),
        ('r.Other="fixed"', None),
        ('r.Key="fixed"; r.Key=raw', None),
        ('r.Key="fixed"; p:=&r; p.Key=raw', None),
        ('r.Key="fixed"; r.reset()', None),
        ('r.Key="fixed"; if ok {r.Key=raw}', None),
    ],
)
def test_struct_overwrite(writes: str, reason: str | None) -> None:
    source = (
        GO + "type Row struct { Key string; Other string }\n"
        "func use(raw string) {r:=Row{Key:raw}; "
        + writes
        + '; db.Query("SELECT "+r.Key)}'
    )
    _check(source, SQL, "db.Query", reason)


def test_global_map_requires_one_read_in_snapshot() -> None:
    text = (
        GO
        + 'var routes = map[string]string{"x":"https://app.invalid"}\nfunc f(k string){http.Get(routes[k])}'
    )
    _check(text, HTTP, "http.Get", "FINITE_TARGETS")
    f = _finding(text, HTTP, "http.Get")
    report = _report(f)
    context.apply_context(
        {
            "input.go": text,
            "other.go": 'package example\nfunc rewrite(s string){routes["x"]=s}',
        },
        report,
    )
    assert report.findings == [f]
    report.skipped_files["other.go"] = "too large"
    context.apply_context({"input.go": text}, report)
    assert report.findings == [f]


def test_numeric_sql_fragment_does_not_prove_a_finite_destination() -> None:
    source = _go(
        'port:=strconv.Itoa(len(raw)); if ok {port="10"}; http.Get("https://"+port)'
    )
    _check(source, HTTP, "http.Get", None)


def test_rule_and_context_cannot_cross_go_calls() -> None:
    source = _go('http.Get(raw); http.Get("https://app.invalid/"); db.Query(raw)')
    _check(source, HTTP, "http.Get(raw)", None)
    _check(source, HTTP, 'http.Get("', "FIXED_REQUEST_TARGET")
    _check(source, SQL, "db.Query", None)


@pytest.mark.parametrize(
    "later",
    [
        "alias:=p; alias.Host=other; http.Get(p.String())",
        "p.Host=other; http.Get(raw)",
        "p,_=url.Parse(other); http.Get(p.String())",
        "change(p); http.Get(p.String())",
        "raw=other; http.Get(raw)",
        "raw=other; http.Get(p.String())",
        "raw,other=other,raw; http.Get(raw)",
        "if ok {p.Host=other}; http.Get(p.String())",
        "http.Get(other)",
    ],
)
def test_go_host_guard_invalidation(later: str) -> None:
    body = 'p,_:=url.Parse(raw); if p.Hostname()!="a.invalid" {return}; ' + later
    _check(_go(body), HTTP, "http.Get", None)


@pytest.mark.parametrize("target", ["raw", "p.String()"])
def test_suffix_is_retention_reason_only(target: str) -> None:
    source = _go(
        'p,_:=url.Parse(raw); if !strings.HasSuffix(p.Hostname(), ".app.invalid") {return}; http.Get('
        + target
        + ")"
    )
    f = _finding(source, HTTP, "http.Get")
    original = f.model_copy(deep=True)
    report = _report(f)
    context.apply_context({"input.go": source}, report)
    assert report.findings == [original] and report.capabilities == []
    info = report.metadata["context_filter"]
    assert isinstance(info, dict)
    assert info["version"] == context.RULE_VERSION
    assert info["source"] == "RepoAudit/src/repoaudit/context_filter.py"
    assert info["retained_reasons"] == {"INITIAL_HOST_SUFFIX_ONLY": 1}


@pytest.mark.parametrize("fmt", ["%c", "%q", "%[1]c", "%s", "%d%c", "%v", "%%d"])
def test_dynamic_integer_to_text_requires_decimal_format(fmt: str) -> None:
    _check(
        _go('n,_:=strconv.Atoi(raw); db.Query(fmt.Sprintf("SELECT ' + fmt + '", n))'),
        SQL,
        "db.Query",
        None,
    )


def test_formatted_values_do_not_cross_sink_roles() -> None:
    text = _go(
        'v:=fmt.Sprintf("https://a.invalid/path/%s", raw); http.Get(v); db.Query(v)'
    )
    _check(text, HTTP, "http.Get", "FIXED_URL_AUTHORITY")
    _check(text, SQL, "db.Query", None)
    text = _go(
        'n,_:=strconv.Atoi(raw); v:=fmt.Sprintf("https://%d/path",n); http.Get(v)'
    )
    _check(text, HTTP, "http.Get", None)
    text = _go(
        'n,_:=strconv.Atoi(raw); q:=fmt.Sprintf("SELECT %d",n); db.Query(q); http.Get(q)'
    )
    _check(text, SQL, "db.Query", "CONSTRAINED_SQL_TEXT")
    _check(text, HTTP, "http.Get", None)


@pytest.mark.parametrize(
    ("body", "fixed"),
    [
        ('bar="abc"\nbar+="def"', True),
        ('bar=raw\nif 3*7>12:\n bar="static"', True),
        ('bar=raw\nif unknown:\n bar="static"', False),
        ('bar=raw\nif unknown:\n bar="a"\nelse:\n bar="b"', True),
        ('x="xy"\nmatch x[1]:\n case "x": bar=raw\n case "y": bar="ok"', True),
        ('bar="a"\ncopy=bar\ncopy+=raw', True),
        ('d={}\nd["a"]=raw\nd["b"]="default"\nbar=d["b"]', True),
        ('d={}\nd["a"]=raw\nd["b"]="default"\nbar=d["a"]', False),
        ('d={}\nd["a"]="value"\nd[raw]=other\nbar=d["a"]', False),
        ('d={}\nd["a"]="value"\ne=d\ne["a"]=raw\nbar=d["a"]', False),
        ('l=[]\nl.append(raw)\nl.append("ok")\nl.pop(0)\nbar=l[0]', True),
        ('l=[]\nl.append("ok")\nother+=alter(l)\nbar=l[0]', False),
        ('l=[]\nl.append("ok")\nother=change(l)\nbar=l[0]', False),
        ('bar="safe"\nbar=raw', False),
        ('bar="safe"\nbar+=raw', False),
        ('bar="safe"\nif (bar:=raw): pass', False),
        ("bar=helper(raw)", False),
        ('bar="safe"\ndef run(bar):\n return yaml.load(bar)', False),
    ],
)
def test_python_local_input(body: str, fixed: bool) -> None:
    _check(
        body + "\nyaml.load(bar, Loader=yaml.Loader)",
        YAML,
        "yaml.load",
        "FIXED_YAML_INPUT" if fixed else None,
    )


def test_pickle_decode_and_scopes() -> None:
    _check(
        'import base64\npickle.loads(base64.b64decode("AAAA"))',
        PICKLE,
        "pickle.loads",
        "FIXED_PICKLE_INPUT",
    )
    _check(
        "import base64\npickle.loads(base64.b64decode(raw))",
        PICKLE,
        "pickle.loads",
        None,
    )
    _check(
        'import base64\nbase64=custom\npickle.loads(base64.b64decode("AAAA"))',
        PICKLE,
        "pickle.loads",
        None,
    )
    _check(
        'def a():\n data=b"x"\ndef b(data):\n return pickle.loads(data)',
        PICKLE,
        "pickle.loads",
        None,
    )
    _check(
        'def a():\n global data\n data=b"x"\n return pickle.loads(data)',
        PICKLE,
        "pickle.loads",
        None,
    )


def test_exact_receipt_and_metadata() -> None:
    source = 'x="语言"; yaml.load("ok"); yaml.load(raw)\r\n'
    fixed = _finding(source, YAML, 'yaml.load("ok")')
    unknown = _finding(source, YAML, "yaml.load(raw)")
    stale, missing, verified, unrelated, wrong = (
        fixed.model_copy(deep=True) for _ in range(5)
    )
    stale.evidence.digest = "0" * 64
    missing.evidence.column = None
    verified.verified = True
    unrelated.id = "other/policy." + YAML
    wrong.id = PICKLE
    kept = [unknown, stale, missing, verified, unrelated, wrong]
    report = _report(fixed, *kept)
    report.capabilities.append(unrelated)
    context.apply_context({"input.py": source}, report)
    assert report.findings == kept
    assert report.capabilities[0] == unrelated and len(report.capabilities) == 2
    assert report.capabilities[1].evidence == fixed.evidence
    info = report.metadata["context_filter"]
    assert (
        isinstance(info, dict)
        and info["considered"] == 6
        and info["moved"] == 1
        and info["retained"] == 5
    )
    assert info["retained_reasons"] == {
        "INELIGIBLE_EVIDENCE": 2,
        "NO_PROOF": 2,
        "EVIDENCE_MISMATCH": 1,
    }


@pytest.mark.parametrize(
    ("source", "rule", "sink"),
    [
        ('yaml.load("ok")\nif :', YAML, "yaml.load"),
        (_go('http.Get("https://app.invalid")\nif '), HTTP, "http.Get"),
        ('yaml.load("ok")\n' + "#" * 140000, YAML, "yaml.load"),
        ('yaml.load("ok")\nx=' + "1+" * 70 + "0", YAML, "yaml.load"),
        (
            _go('http.Get("https://app.invalid"); n:=' + "1+" * 70 + "0"),
            HTTP,
            "http.Get",
        ),
    ],
)
def test_bad_parse_or_budget_keeps_all(source: str, rule: str, sink: str) -> None:
    _check(source, rule, sink, None)


def test_limits_and_missing_input(monkeypatch: pytest.MonkeyPatch) -> None:
    source = 'yaml.load("ok")'
    f = _finding(source, YAML, "yaml.load")
    monkeypatch.setattr(context, "_MAX_SIGNALS", 1)
    monkeypatch.setattr(context, "_MAX_BYTES", 1)
    report = _report(f, f)
    context.apply_context({"input.py": source}, report)
    assert report.findings == [f, f]
    info = report.metadata["context_filter"]
    assert isinstance(info, dict) and info["retained_reasons"] == {
        "SIGNAL_BUDGET": 1,
        "PARSE_BUDGET": 1,
    }
    report = _report(f)
    context.apply_context({}, report)
    assert report.findings == [f]


def _matched(
    case: dict[str, Any], files: dict[str, str], findings: list[Finding]
) -> bool:
    for f in findings:
        e = f.evidence
        if (
            e.file == case["file"]
            and f"CWE-{case['cwe']}" in f.weaknesses
            and e.line in case["anchors"]
        ):
            raw = files[e.file].split("\n")[e.line - 1].rstrip("\r").encode()
            if hashlib.sha256(raw).hexdigest() == e.digest:
                return True
    return False


@pytest.mark.parametrize(
    ("language", "cohort", "pattern", "expected"),
    [
        (
            "go",
            "sast",
            r"go/testcode/benchmark_test_[0-9]{5}\.go",
            {918: (19, 21, 10, 25), 89: (50, 17, 1, 65)},
        ),
        (
            "python",
            "owasp",
            r"testcode/BenchmarkTest[0-9]{5}\.py",
            {502: (18, 12, 3, 36)},
        ),
    ],
)
def test_frozen_development(
    language: str,
    cohort: str,
    pattern: str,
    expected: dict[int, tuple[int, int, int, int]],
) -> None:
    archive = os.getenv("REPOAUDIT_CONTEXT_DEVELOPMENT")
    inputs = os.getenv("REPOAUDIT_CONTEXT_INPUTS")
    if not archive or not inputs:
        pytest.skip("Optional frozen Development replay needs both archive and inputs")
    root = Path(archive)
    raw = (root / "raw/1/repoaudit/v0.3.0" / language / "results.json").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == {
            "go": "05376aa1f41a70b0a519fbbb0624cf97df0777a02e3c9d0d736d6566f7227131",
            "python": "3a4ba2b6bd7659eb17293fc0b53c9feb10be603450cd7b69b02eda975514be4e",
        }[language]
    )
    report = Report.model_validate_json(raw)
    files = {}
    cases = []
    labels = (root / "receipts/cases.jsonl").read_bytes()
    assert (
        hashlib.sha256(labels).hexdigest()
        == "18b8099ddb6ca469a55ed8c18cf57f60921e22b942f753c8482581e11276ead4"
    )
    for line in labels.splitlines():
        case = json.loads(line)
        if case["language"] != language or case["cohort"] != cohort:
            continue
        name = case["file"]
        assert re.fullmatch(pattern, name)
        path = Path(inputs) / language / name
        assert (
            path.resolve().is_relative_to((Path(inputs) / language).resolve())
            and not path.is_symlink()
        )
        data = path.read_bytes()
        assert hashlib.sha256(data).hexdigest() == case["sha256"]
        files[name] = data.decode()
        if case["cwe"] in expected:
            cases.append(case)
    assert len(files) == {"go": 1350, "python": 1230}[language]
    before = [f.model_copy(deep=True) for f in report.findings]
    checks = [c.model_copy(deep=True) for c in report.checks]
    old = len(report.capabilities)
    context.apply_context(files, report)
    moved = report.capabilities[old:]
    assert report.checks == checks
    assert len(moved) == {"go": 48, "python": 9}[language]
    assert len(report.findings) + len(moved) == len(before)
    for item in moved:
        assert any(
            item
            == prev.model_copy(
                update={"classification_basis": item.classification_basis}
            )
            for prev in before
            if prev.id == item.id and prev.evidence == item.evidence
        )
    stats: Counter[tuple[int, str]] = Counter()
    for case in cases:
        cwe = case["cwe"]
        original = _matched(case, files, before)
        current = _matched(case, files, report.findings)
        if case["positive"]:
            assert current == original and not _matched(case, files, moved), case["id"]
            stats[cwe, "tp"] += int(current)
        else:
            stats[cwe, "negative"] += 1
            stats[cwe, "before"] += int(original)
            stats[cwe, "after"] += int(current)
    for cwe, counts in expected.items():
        assert (
            tuple(stats[cwe, key] for key in ("tp", "before", "after", "negative"))
            == counts
        )


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            'n,_:=strconv.Atoi(raw); m:=n; db.Query(fmt.Sprintf("SELECT %d",m))',
            "CONSTRAINED_SQL_TEXT",
        ),
        ('n,_:=strconv.Atoi(raw); m:=n; db.Query(fmt.Sprintf("SELECT %c",m))', None),
        (
            'n,_:=strconv.Atoi(raw); q:=fmt.Sprintf("SELECT %d",n); q=raw; db.Query(q)',
            None,
        ),
        (
            'n,_:=strconv.Atoi(raw); q:=fmt.Sprintf("SELECT %d",n); mutate(&q); db.Query(q)',
            None,
        ),
        (
            'n,_:=strconv.Atoi(raw); q:=fmt.Sprintf("SELECT %d",n); db.Query(transform(q))',
            None,
        ),
        (
            'n,_:=strconv.Atoi(raw); q:=fmt.Sprintf("SELECT %d",n); if ok {q=raw}; db.Query(q)',
            None,
        ),
        ("n,_:=strconv.Atoi(raw); db.Query(fmt.Sprintf(raw,n))", None),
        ('n,_:=strconv.Atoi(raw); db.Query(fmt.Sprintf("SELECT %x",n))', None),
        ('n,_:=strconv.Atoi(raw); db.Query(fmt.Sprintf("SELECT %d,%c",n,n))', None),
        ('s:=Request{}; s.Q="SELECT 1"; s.Q=raw; db.Query(s.Q)', None),
        ('s:=Request{}; s.Q="SELECT 1"; change(&s); db.Query(s.Q)', None),
        ('s:=Request{}; s.Q="SELECT 1"; db.Query(s.Q)', "FIXED_SQL_TEXT"),
    ],
)
def test_sql_binding_at_last_use(body: str, expected: str | None) -> None:
    src = _go(body).replace(GO, GO + "type Request struct { Q string }\n")
    _check(src, SQL, "db.Query", expected)


@pytest.mark.parametrize(
    "body",
    [
        'dest:=os.Getenv("SERVICE"); if dest=="" {return}; http.Get(dest)',
        'base:=os.Getenv("SERVICE"); p,_:=url.Parse(base); q:=p.Query(); q.Set("key",raw); p.RawQuery=q.Encode(); http.Get(p.String())',
        "p,_:=url.Parse(raw); ips,_:=net.LookupIP(p.Hostname()); for _,ip:=range ips { if ip.IsPrivate(){return} }; http.Get(raw)",
        "p,_:=url.Parse(raw); if !valid(p.Hostname()){return}; http.Get(p.String())",
        'p,_:=url.Parse(raw); if p.Scheme!="https"{return}; http.Get(raw)',
        'p,_:=url.Parse(raw); if p.Host!="" || p.Scheme!="" {return}; http.Get("https://a.invalid"+p.Path)',
        'p,_:=url.Parse(raw); if p.Hostname()!="a.invalid" && ok {return}; http.Get(raw)',
        'p,_:=url.Parse(raw); if ok { if p.Hostname()!="a.invalid" {return} }; http.Get(raw)',
        'p,_:=url.Parse(raw); if p.Hostname()!="a.invalid" {return}; q,_:=url.Parse(other); http.Get(q.String())',
        'p,_:=url.Parse(raw); if p.Hostname()!="a.invalid" {return}; http.Get(transform(p.String()))',
        "if !approved(raw) {return}; http.Get(raw)",
        "t,err:=parse(other); if err!=nil || !t.Valid {return}; http.Get(t.Target)",
    ],
)
def test_final_destination_must_be_proven_on_every_path(body: str) -> None:
    src = _go(body).replace("import (", 'import ("os"; ')
    _check(src, HTTP, "http.Get", None)
