"""Independent syntax fixtures for the Rust development recheck. Never execute Rust."""

import hashlib

import pytest

from repoaudit.models import Report
from repoaudit.rust_quality import inspect_rust


def _scan(
    body: str, helper: str = "", *, flow: bool = True, params: str = "r: &HttpRequest"
) -> Report:
    source = f"{helper}\nfn show({params}) -> PageResponse {{\n{body}\n}}"
    report = Report(
        repository="fixture",
        commit_sha="0" * 40,
        revision_kind="synthetic",
        configuration={},
    )
    inspect_rust("view.rs", source, report, enable_flow=flow, enable_rules=False)
    if flow:
        files = report.metadata["rust_quality_files"]
        assert isinstance(files, dict)
        assert files["view.rs"]["status"] in {
            "ANALYZED",
            "PARTIAL",
        }
    assert len(report.findings) == len(report.flows)
    for finding, trace in zip(report.findings, report.flows, strict=True):
        assert finding.verification == "STATIC_PATH_VERIFIED"
        assert finding.detection_method == "STATIC_DATA_FLOW"
        assert trace.path == [*finding.supporting_evidence, finding.evidence]
        for point in trace.path:
            line = source.splitlines()[point.line - 1]
            assert point.digest == hashlib.sha256(line.encode()).hexdigest()
            assert point.column is not None and 1 <= point.column <= len(line)
    return report


@pytest.mark.parametrize(
    ("cwe", "rule", "body"),
    [
        (
            22,
            "PATH",
            'let name = r.cookie("file");\nif name.len() >= 256 { return invalid(); }\nstd::fs::read(name)',
        ),
        (
            78,
            "COMMAND",
            """let q = r.query_string();
if q.contains('!') || q.contains('~') {return invalid();}
std::process::Command::new("bash").args(["-c", &q]).spawn()""",
        ),
        (
            79,
            "HTML",
            """let note = r.body_str();
if note == "preview" { return preview(); }
PageResponse::html(format!("<section>{note}</section>"))""",
        ),
        (
            79,
            "HTML",
            """let text = r.body_str().replace('<', "").replace('>', "");
PageResponse::ok(format!("<article title='{}'>X</article>", text))""",
        ),
        (918, "SSRF", 'let target = r.header("link");\nureq::head(&target).call()'),
        (
            200,
            "ENV",
            """let vars = std::env::vars_os().collect::<Vec<_>>();
let output = format!("{vars:?}");
HttpResponse::Ok().body(output)""",
        ),
        (
            209,
            "ERROR",
            """let arg = r.param("id");
let text = format!("SELECT id FROM clients WHERE client={}", arg);
PageResponse::error(format!("Could not run: {}", text))""",
        ),
        (
            209,
            "ERROR",
            """let trace = std::backtrace::Backtrace::force_capture();
PageResponse::error(format!("{:?}", trace))""",
        ),
    ],
)
def test_new_paths_are_grounded(cwe: int, rule: str, body: str) -> None:
    report = _scan(body)
    (hit,) = report.findings
    assert hit.id == f"RA-WEB-RUST-{rule}"
    assert hit.weaknesses == [f"CWE-{cwe}"]
    assert hit.evidence.line == 3 + body.count("\n")
    if rule in {"ENV", "ERROR"}:
        assert hit.classification_basis == f"RUST_{rule}_TO_RESPONSE"
        assert report.flows[0].data_type != "HTTP request input"
        assert "clients" not in report.model_dump_json()
    assert not _scan(body, flow=False).findings


def test_render_call_preserves_original_argument_and_helper_expression() -> None:
    report = _scan(
        "let label = r.query_string();\nlet page = wrap(&label);\nPageResponse::ok(&page)",
        'fn wrap(value:&str)->String { format!("<aside>{value}</aside>") }',
    )
    (hit,) = report.findings
    assert hit.id == "RA-WEB-RUST-HTML"
    assert [e.line for e in hit.supporting_evidence] == [3, 3, 4, 1, 4, 4]
    assert hit.evidence.line == 5


def test_parse_failure_preserves_only_original_argument() -> None:
    report = _scan("""let raw = r.cookie("index");
let count = raw.parse::<u32>();
match count {
    Ok(value) => PageResponse::ok(format!("<p>{value}</p>")),
    Err(_) => {
        let page = format!("<aside>{raw}</aside>");
        PageResponse::html(page)
    }
}""")
    (hit,) = report.findings
    assert hit.id == "RA-WEB-RUST-HTML" and hit.evidence.line == 9


def test_character_guard_only_limits_the_original_value() -> None:
    report = _scan("""let program = r.param("app");
let other = program.clone();
if program.contains('/') { return invalid(); }
std::process::Command::new(other).status();
let x = r.header("entry");
std::fs::read(x)""")
    assert [f.id for f in report.findings] == ["RA-WEB-RUST-PATH"]


@pytest.mark.parametrize(
    "body",
    [
        """let program=r.header("mode");
if program.contains('/') {return invalid();}
std::process::Command::new(program).output()""",
        """let name=r.header("name");
if !allowed(name) {return invalid();}
std::fs::read(name)""",
        """let mut name=r.header("name");
if name.len() > 512 {name = "default";}
std::fs::read(name)""",
        """let name=r.header("name");
if name != "allowed" {return invalid();}
std::fs::read(name)""",
        """let raw=r.body_str();
let filtered=raw.replace('<',"").replace('>',"");
PageResponse::ok(format!("<div>{filtered}</div>"))""",
        """let txt=r.body_str().replace('<',"").replace('>',"").replace('"', "&quot;");
PageResponse::ok(format!("<a title=\\"{}\\">",txt))""",
        """let v=r.body_str();
match v.parse::<u64>() {
    Ok(n)=>PageResponse::ok(format!("<p>{n}</p>")),
    Err(v)=>PageResponse::ok(format!("<p>{v}</p>"))
}""",
        """let v=r.body_str();
match v.parse::<u64>() {
    Ok(n)=>PageResponse::ok("good"),
    Err(_)=>PageResponse::ok(format!("<p>{v}</p>"))
};
PageResponse::ok("safe")""",
        'let link = r.param("location"); let _builder = ureq::get(&link);',
        'let name = r.param("q"); ureq::get(&format!("https://example.invalid/?q={name}")).call()',
        'let name = r.param("q"); mimic::get(name).call()',
        'let name = r.param("q"); PageResponse::ok(format!("URL: {}", name))',
        "let data = r.body_str(); let parsed: serde_json::Value = serde_json::from_str(data)?;",
        'let info = std::env::vars().count(); PageResponse::ok(format!("{info}"))',
        'let info = std::env::vars().filter(is_public).collect(); PageResponse::ok(format!("{info:?}"))',
        'let vars = std::env::vars().collect(); let _unused = PageResponse::ok(format!("{vars:?}")); PageResponse::ok("ready")',
        'let secret = std::backtrace::Backtrace::capture(); log(&secret); PageResponse::error("Try again")',
        'let sql = format!("SELECT count(*) FROM logs WHERE id={}", r.header("id")); PageResponse::ok(sql)',
        'let label = r.header("tag"); PageResponse::error(format!("Unable to display {label}"))',
        'let input = r.body_str(); PageResponse::error(format!("trace: {input}"))',
    ],
)
def test_no_operation_or_unproven_propagation(body: str) -> None:
    assert not _scan(body).findings


@pytest.mark.parametrize(
    "helper",
    [
        'fn wrap(text:&str)->String { format!("<p>fixed</p>") }',
        'fn wrap(text:&str)->String { format!("<p>{}</p>", escape(text)) }',
        'fn wrap(a:&str)->String { format!("<p>{text}</p>") }',
        'fn wrap(a:&str)->String { format!("<p>{a}</p>") } fn wrap(a:&str)->String { String::new() }',
        'fn wrap(a:&str)->String { let clean = safe(a); format!("<p>{clean}</p>") }',
    ],
)
def test_unproven_renderers_inherit_no_caller_values(helper: str) -> None:
    assert not _scan(
        "let text = r.query_string(); PageResponse::ok(wrap(text))", helper
    ).findings


def test_shadowed_renderer_is_not_resolved() -> None:
    helper = 'fn wrap(a:&str)->String { format!("<p>{a}</p>") }'
    body = "let text = r.query_string(); PageResponse::ok(wrap(text))"
    assert not _scan(body, helper, params="r: &HttpRequest, wrap: Formatter").findings
    assert not _scan("let wrap = sanitize;\n" + body, helper).findings
    assert not _scan("use other::wrap;\n" + body, helper).findings


def test_local_http_lookalike_is_not_a_transport() -> None:
    helper = "mod ureq { pub fn get(_: &str) -> Mock { Mock } }"
    assert not _scan("ureq::get(r.query_string()).call()", helper).findings


def test_renderer_expansion_is_bounded() -> None:
    source = (
        'fn render(msg:&str)->String { format!("<p>{msg}</p>' + "x" * 960 + '") }\n'
        'fn handle(r:&Request){ let a=r.param("a");\n'
        + "let p=render(a);\n" * 320
        + "}"
    )
    report = Report(
        repository="fixture",
        commit_sha="0" * 40,
        revision_kind="synthetic",
        configuration={},
    )
    inspect_rust("large.rs", source, report)
    files = report.metadata["rust_quality_files"]
    assert isinstance(files, dict)
    receipt = files["large.rs"]
    assert receipt["status"] == "BUDGET_EXHAUSTED"
    assert receipt["reason"] == "format helper budget"
