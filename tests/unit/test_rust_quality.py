"""Only parse synthetic strings. The Rust snippets never leave this process."""

import hashlib

import pytest

from repoaudit.models import Report
from repoaudit.rust_quality import MAX_BYTES, MAX_FILE, MAX_TOTAL, inspect_rust


def _report():
    return Report(
        repository="fixture",
        commit_sha="0" * 40,
        revision_kind="synthetic",
        configuration={},
    )


def _inspect(body, *, imports="", typ="HttpRequest", rules=True, flow=True):
    source = imports + "\nfn endpoint(http: &" + typ + ") {\n" + body + "\n}\n"
    report = _report()
    inspect_rust("handler.rs", source, report, enable_rules=rules, enable_flow=flow)
    file = report.metadata["rust_quality_files"]["handler.rs"]
    assert file["status"] in {"ANALYZED", "PARTIAL"}
    assert file["findings"] == len(report.findings)
    lines = source.split("\n")
    for f in report.findings:
        assert not f.verified
        for e in [f.evidence, *f.supporting_evidence]:
            assert e.file == "handler.rs"
            line = lines[e.line - 1]
            assert e.digest == hashlib.sha256(line.encode()).hexdigest()
            assert 1 <= e.column <= len(line)
    return report


@pytest.mark.parametrize(
    ("rule", "cwe", "snippet"),
    [
        (
            "PATH",
            22,
            'let arg = http.param("document");\nlet p = std::path::Path::new("data").join(arg);\nstd::fs::read(&p)',
        ),
        (
            "PATH",
            22,
            'let x = Params { id: http.header("name") };\nlet p=format!("docs/{}", x.id);\ntokio::fs::read_to_string(&p).await?',
        ),
        (
            "PATH",
            22,
            'let file = http.cookie("resource");\nlet folder=format!("archive/{file}");\nstd::fs::metadata(folder)',
        ),
        (
            "PATH",
            22,
            'let input = http.query_param("f");\nlet mut arg = "fixed";\narg = input;\nstd::fs::File::open(arg)',
        ),
        (
            "COMMAND",
            78,
            'let line = http.body_str();\nstd::process::Command::new("/bin/sh").arg("-c").arg(line).output()',
        ),
        (
            "COMMAND",
            78,
            'let msg = http.param("label");\nlet script = format!("echo {}", msg);\ntokio::process::Command::new("bash").args(["-c", &script]).spawn()',
        ),
        (
            "COMMAND",
            78,
            'let program = http.param("tool");\nstd::process::Command::new(&program).status()',
        ),
        (
            "HTML",
            79,
            'let v = http.query_string();\nlet markup = format!("<p>{v}</p>");\nPageResponse::ok(&markup)',
        ),
        (
            "HTML",
            79,
            'let val = http.param("v");\nlet markup = format!("<b>{}</b>", val);\nreturn HttpResponse::Ok().body(markup);',
        ),
        ("HTML", 79, 'let user = http.param("render");\naxum::response::Html(user)'),
        (
            "SQL",
            89,
            'let term = http.param("term");\nlet sql = format!("select {} from orders", term);\nsqlx::query(&sql)',
        ),
        ("SSRF", 918, 'let addr = http.param("endpoint");\nreqwest::get(addr).await?'),
        (
            "SSRF",
            918,
            'let host = http.header("server");\nlet url = format!("https://{host}/list");\nreqwest::blocking::get(url)',
        ),
    ],
)
def test_request_flow_and_precise_location(rule, cwe, snippet):
    report = _inspect(snippet)
    (finding,) = report.findings
    (trace,) = report.flows
    assert finding.id == "RA-WEB-RUST-" + rule
    assert finding.weaknesses == [f"CWE-{cwe}"]
    assert finding.evidence.line == 3 + snippet.count("\n")
    assert trace.path == [*finding.supporting_evidence, finding.evidence]
    assert trace.source.line == 3
    assert trace.verification == finding.verification == "STATIC_PATH_VERIFIED"
    assert finding.analysis_limit and finding.recommendation
    assert finding.detection_method == "STATIC_DATA_FLOW"


@pytest.mark.parametrize(
    "snippet",
    [
        'let mut arg = http.param("item"); arg = "static"; std::fs::read(arg);',
        'let arg = http.param("item"); let arg = "static"; std::fs::read(arg);',
        'let mut arg = http.param("item"); arg.clear(); std::fs::read(arg);',
        'let mut arg = http.param("item"); rewrite(&mut arg); std::fs::read(arg);',
        'let arg = http.param("item"); if !allowed(&arg) { return; } std::fs::read(arg);',
        'let arg = http.param("item"); std::fs::write("stable",arg);',
        'let arg = http.param("item"); let item = T { a:arg,b:"public" }; std::fs::read(item.b);',
        'let arg = http.param("item"); let p = std::path::Path::new(arg).file_name()?; std::fs::read(p);',
        'let arg = http.param("item"); let p = format!("literal/{{arg}}"); std::fs::read(p);',
        'let text = http.param("item"); std::process::Command::new("echo").arg(text).output();',
        'let run = http.param("run"); let builder = std::process::Command::new(run);',
        'let run = http.param("run"); std::process::Command::new("sh").args(["-c","echo","fixed",run]).output();',
        'let run = http.param("run"); DisplayCommand::new(run).output();',
        'let x = html_encode(http.param("text")); PageResponse::ok(format!("<p>{}</p>", x))',
        'let x = http.param("text"); let mut r = PageResponse::ok(format!("<p>{x}</p>")); r.body = "safe"; r',
        'let x = http.param("text"); PageResponse::ok(format!("message {x}"))',
        'let q = http.param("q"); sqlx::query("select value from orders where id=?").bind(q);',
        'let q = http.param("q"); let msg=format!("select {} from products",q); PageResponse::ok(msg)',
        'let segment = http.param("name"); reqwest::get(format!("https://example.invalid/users/{}",segment));',
        'let raw = http.param("address"); let url = allowed_url(raw)?; reqwest::get(url);',
        'let raw = http.param("address"); demo::get(raw);',
        '// reqwest::get(http.param("x"));\nlet s = "std::fs::read(http.body_str())";',
        'let item = http.param("item"); return; std::fs::read(item);',
        'let name = http.param("item"); let result = serde_json::from_str(&name);',
        'let tag = http.param("item"); let algorithm=hash_for_display(tag);',
    ],
)
def test_controls_are_not_scored(snippet):
    report = _inspect(snippet)
    assert report.findings == report.flows == []


def test_typed_request_required_and_bindings_do_not_leak():
    assert not _inspect('std::fs::read(http.param("key"));', typ="Store").findings
    report = _report()
    inspect_rust(
        "two.rs",
        'fn f(r:&Request){ let item = r.param("item"); } fn g(r:&Request){std::fs::read(item);}',
        report,
    )
    assert not report.findings


def test_imported_apis_unicode_and_shared_line():
    body = 'let label = "é"; Command::new(http.param("id")).output(); fs::read(format!("docs/{}", http.param("slug")));'
    report = _inspect(body, imports="use std::process::{Command, Stdio}; use std::fs;")
    a, b = report.findings
    assert a.evidence.line == b.evidence.line == 3
    assert [a.evidence.column, b.evidence.column] == [
        body.index("Command::") + 1,
        body.index("fs::read") + 1,
    ]
    assert a.evidence.digest == b.evidence.digest
    assert a.fingerprint != b.fingerprint
    assert not any(word in report.model_dump_json() for word in ('"slug"', "docs/"))


@pytest.mark.parametrize(
    ("statement", "rule", "cwe"),
    [
        ("reqwest::Client::builder().danger_accept_invalid_certs(true);", "TLS", 295),
        (
            "native_tls::TlsConnector::builder().danger_accept_invalid_certs(true);",
            "TLS",
            295,
        ),
        ("des::Des::new(&data);", "CRYPTO", 327),
        ("rc4::Rc4::new_from_slice(&data);", "CRYPTO", 327),
    ],
)
def test_structural_signals_are_not_verified_flows(statement, rule, cwe):
    report = _inspect(statement, flow=False)
    (f,) = report.findings
    assert f.id == "RA-STRUCT-RUST-" + rule
    assert f.weaknesses == [f"CWE-{cwe}"]
    assert f.evidence.line == 3
    assert f.verification == "HEURISTIC_MATCH"
    assert not f.supporting_evidence and not report.flows


def test_structural_negatives():
    report = _inspect("""reqwest::Client::builder().danger_accept_invalid_certs(false);
    Config::builder().danger_accept_invalid_certs(true);
    let desc = "des::Des::new(&data)";
    Listing::new(&values);
    demo::Des::new(&key);
    // rc4::Rc4::new_from_slice(&data);
    """)
    assert not report.findings


def test_independent_engine_switches():
    code = 'des::Des::new(&data); std::fs::read(http.header("path"));'
    assert [f.id for f in _inspect(code, rules=False).findings] == ["RA-WEB-RUST-PATH"]
    assert [f.id for f in _inspect(code, flow=False).findings] == [
        "RA-STRUCT-RUST-CRYPTO"
    ]
    report = _report()
    inspect_rust("src.rs", code, report, enable_flow=False, enable_rules=False)
    inspect_rust("other.txt", code, report)
    assert not report.metadata and not report.findings


def test_parse_and_resource_limits_are_visible():
    report = _report()
    inspect_rust("broken.rs", "fn a( {", report)
    inspect_rust("size.rs", " " * (MAX_BYTES + 1), report)
    inspect_rust("deep.rs", "fn f(){ " + "(" * 80 + "1" + ")" * 80 + " }", report)
    inspect_rust(
        "full.rs",
        "fn f(){\n" + "des::Des::new(&data);\n" * (MAX_FILE + 1) + "}",
        report,
    )
    assert len(report.findings) == MAX_FILE
    report.metadata["rust_quality_findings"] = MAX_TOTAL
    inspect_rust("total.rs", "fn f(){des::Des::new(&data);}", report)
    records = report.metadata["rust_quality_files"]
    assert records["broken.rs"]["status"] == "FAILED"
    assert all(
        records[file + ".rs"]["status"] == "BUDGET_EXHAUSTED"
        for file in ("size", "deep", "full", "total")
    )


def test_multiline_tls_cites_the_verification_option():
    result = _inspect(
        "reqwest::Client::builder()\n    .danger_accept_invalid_certs(\n        true,\n    );"
    )
    (f,) = result.findings
    assert (f.evidence.line, f.evidence.column) == (4, 6)


def test_uppercase_shell_flag_is_not_inline_execution():
    r = _inspect(
        'std::process::Command::new("sh").args(["-C", http.param("v")]).output();'
    )
    assert not r.findings


def test_end_to_end_links_report_and_observes_ablations():
    from repoaudit.acquisition import Snapshot
    from repoaudit.analysis import analyze
    from repoaudit.evidence_index import link_evidence

    files = {
        "input.rs": 'fn get(r:&Request){std::fs::read(r.param("id")); des::Des::new(&data);}'
    }
    for flow, rules in [(True, True), (False, True), (True, False)]:
        report = analyze(
            Snapshot("fixture", files=files),
            "deep",
            enable_flow=flow,
            enable_rules=rules,
        )
        link_evidence(report)
        ids = {f.id: f for f in report.findings}
        assert ("RA-STRUCT-RUST-CRYPTO" in ids) == rules
        assert ("RA-WEB-RUST-PATH" in ids) == flow
        if flow:
            hit = ids["RA-WEB-RUST-PATH"]
            (index,) = hit.flow_indices
            assert report.flows[index].path == [*hit.supporting_evidence, hit.evidence]


def test_explicit_format_values_shadow_outer_capture():
    assert not _inspect(
        'let doc = http.param("id"); std::fs::read(format!("path/{doc}",doc="fixed"));'
    ).findings
    assert not _inspect(
        'let doc = http.param("id"); std::fs::read(format!("path/{doc}",doc=sanitize(&doc)));'
    ).findings
    result = _inspect(
        'let doc = "fixed";\nstd::fs::read(format!("path/{doc}",doc=http.param("id")));'
    )
    (finding,) = result.findings
    assert finding.id == "RA-WEB-RUST-PATH"
    assert finding.supporting_evidence[0].line == 4


@pytest.mark.parametrize("suffix", ["/{}", "?query={}", "#{}", ":8080?user={}"])
def test_url_fixed_authority(suffix):
    body = (
        'reqwest::get(format!("https://api.example.invalid'
        + suffix
        + '", http.param("key")));'
    )
    assert not _inspect(body).findings


def test_batch_parameter_without_http_context_is_not_an_input():
    assert not _inspect(
        'std::fs::read(http.param("item"));', typ="BatchRequest"
    ).findings
