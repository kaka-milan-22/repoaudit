import asyncio
import hashlib
import json
from pathlib import Path

import httpx
import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.config import Config
from repoaudit.models import Check, Report
from repoaudit.provider_adapter import WireError, usage
from repoaudit.providers import context, estimated_cost, review
from repoaudit.review_context import source_line

DATA = json.loads(
    (Path(__file__).parents[1] / "fixtures/deep/boundaries.json").read_bytes()
)


@pytest.mark.parametrize("case", DATA, ids=[c["label"] for c in DATA])
def test_boundary_cases(case):
    snap = Snapshot("synthetic", commit="a" * 40, files=case["files"])
    report = analyze(snap, "standard")
    hits = [f for f in report.findings if f.id == case["rule"]]
    assert bool(hits) == case["expected"]
    for f in hits:
        assert (
            f.supporting_evidence
            and f.verification == "PARTIAL_PATH"
            and not f.verified
        )
        for e in [f.evidence, *f.supporting_evidence]:
            assert (
                hashlib.sha256(
                    snap.files[e.file].split("\n")[e.line - 1].encode()
                ).hexdigest()
                == e.digest
            )
        assert context(f, snap, report)["commit_sha"] == snap.commit


def test_wrapped_return_used_by_caller():
    src = """package app
import ("net/http";"log";"fmt")
func send(keyToken string) error {
u := "https://example.invalid/"+keyToken
_,err:=http.Get(u)
return fmt.Errorf("transport: %w",err)
}
func job(){e:=send(config.Token);log.Print(e)}
"""
    hits = analyze(Snapshot("sample", files={"a.go": src}), "standard").findings
    assert any(
        f.classification_basis == "LOG_OUTPUT" and f.evidence.line == 8 for f in hits
    )


@pytest.mark.parametrize(
    "line,category",
    [
        (
            'cp "$file" /Users/sampleuser/Library/LaunchAgents/sampleuser.plist',
            "USER_LAUNCH_AGENT",
        ),
        ('cp "$file" /etc/systemd/system/example.service', "SYSTEMD_UNIT"),
        ("mkdir /tmp/sampleuser", "TEMPORARY_PATH"),
    ],
)
def test_shell_context(line, category):
    text = source_line("installer.sh", line, 1)
    assert category in text and "sampleuser" not in text
    assert "dummy-token" not in source_line("a.sh", 'password="dummy-token"', 1)


@pytest.mark.parametrize(
    "states,expected",
    [
        (["PASS", "PASS"], "NO_KNOWN_ADVISORIES"),
        (["FAILED", "PASS"], "SCANNER_FAILED"),
        (["PASS", "SKIPPED"], "PARTIAL_SCANNER_COVERAGE"),
        (["SKIPPED", "NOT_AVAILABLE"], "NOT_ANALYZED"),
    ],
)
def test_dependency_status(states, expected):
    r = Report(
        repository="fixture",
        commit_sha="a" * 40,
        revision_kind="synthetic",
        configuration={},
        checks=[
            Check(name=n, status=s)
            for n, s in zip(["trivy", "osv-scanner"], states, strict=True)
        ],
    )
    assert r.dependency_assessment["status"] == expected
    assert (
        r.dependency_assessment["coverage"] != "COMPLETE"
        and r.dependency_assessment["database_freshness"] == "UNKNOWN"
    )


def test_token_subsets_and_cache_creation():
    counts, total, complete = usage(
        {
            "usage": {
                "input_tokens": 12,
                "cache_creation_input_tokens": 8,
                "cache_read_input_tokens": 6,
                "output_tokens": 4,
            }
        }
    )
    assert (
        complete
        and total == 30
        and counts["input"] == 26
        and counts["uncached_input"] == 12
    )
    prices = {
        "input_usd_per_million": 2,
        "output_usd_per_million": 4,
        "cached_input_usd_per_million": 1,
        "cache_write_usd_per_million": 3,
    }
    assert estimated_cost(Config(**prices), counts) is None
    assert (
        estimated_cost(
            Config(
                **prices,
                pricing_updated_at="2026-01-01",
                pricing_source="https://example.invalid/rates",
            ),
            counts,
        )
        == 70 / 1e6
    )
    with pytest.raises(WireError):
        usage(
            {
                "usage": {
                    "input_tokens": 2,
                    "output_tokens": 4,
                    "output_tokens_details": {"reasoning_tokens": 5},
                }
            }
        )
    assert usage({}) is None


def test_mock_cost_reporting_and_reservations(monkeypatch):
    def respond(req):
        p = json.loads(json.loads(req.content)["messages"][-1]["content"])
        answer = {
            "file": p["file"],
            "line": p["line"],
            "quote": p["context"][str(p["line"])],
            "assessment": "insufficient",
        }
        return httpx.Response(
            200,
            json={
                "model": "test",
                "choices": [{"message": {"content": json.dumps(answer)}}],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 60,
                    "prompt_tokens_details": {"cached_tokens": 20},
                    "completion_tokens_details": {"reasoning_tokens": 45},
                },
            },
        )

    client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: client(transport=httpx.MockTransport(respond), **kw),
    )
    cfg = Config(
        provider="compatible",
        allow_send=True,
        model="test",
        endpoint="https://example.invalid/chat",
        candidates=1,
        max_requests=1,
        input_usd_per_million=2,
        cached_input_usd_per_million=1,
        output_usd_per_million=4,
        cost_budget_usd=1,
        pricing_source="https://example.invalid/pricing",
        pricing_updated_at="2026-01-01",
    )
    s = Snapshot("s", files={"x.py": 'import os\nx=os.getenv("SYNTHETIC")'})
    r = analyze(s, "standard")
    asyncio.run(review(s, r, cfg, True))
    u = r.metadata["llm_usage"]
    assert u["estimated_cost_usd"] == 420 / 1e6 and u["provider_reported_tokens"] == 160
    assert (
        u["cost_per_request_usd"] == u["estimated_cost_usd"]
        and u["cost_per_classification_usd"] is None
    )
    assert u["tokens_reserved"] + u["remaining_admission_budget"] == cfg.token_budget
    assert (
        len(u["request_latency_seconds"])
        == u["requests_sent"]
        == u["successful_requests"]
        == 1
    )


def test_checked_shared_path_has_separate_evidence_and_exclusive_negative():
    code = 'p="/tmp/demo.txt"\nif not os.path.exists(p):\n    with open(p,"w") as stream: pass'

    def matches(src):
        return [
            f
            for f in analyze(
                Snapshot("case", files={"case.py": src}), "standard"
            ).findings
            if f.id == "RA-TMP-SHARED"
        ]

    hit = matches(code)[0]
    assert {"CWE-59", "CWE-367"} <= set(hit.weaknesses)
    assert [e.line for e in hit.supporting_evidence] == [1, 2]
    assert not matches(code.replace('"w"', '"x"'))


def test_unresolved_markup_capability_and_safe_listener():
    s = Snapshot(
        "case",
        files={
            "a.ts": "function view(x:string){ panel.innerHTML=x; panel.addEventListener('click', handler); }"
        },
    )
    r = analyze(s, "standard")
    caps = [f for f in r.capabilities if f.id == "RA-DOM-CAPABILITY"]
    assert len(caps) == 1 and caps[0].verification == "UNRESOLVED"
    assert not any(f.id == "RA-DOM-CONTEXT" for f in r.findings)


def test_environment_derived_url_field():
    src = """package app
import ("os";"fmt";"net/http")
func send() error {
x:=os.Getenv("SYNTHETIC_API_TOKEN")
p:=fmt.Sprintf("https://example.invalid/%s",x)
_,fail:=http.Get(p)
return fail
}"""
    r = analyze(Snapshot("case", files={"svc.go": src}), "standard")
    assert any(
        f.id == "RA-CREDENTIAL-ERROR" and f.supporting_evidence[0].line == 4
        for f in r.findings
    )


@pytest.mark.parametrize(
    "source,expected",
    [
        (
            "function render(item){const alias=item; node.innerHTML=alias} render(location.hash)",
            True,
        ),
        (
            "const render = item => document.writeln(item); render(document.cookie)",
            True,
        ),
        ("const f=function(item){node.innerHTML=item}; f(location.search)", True),
        ("(function({label: x}) { node.innerHTML=x })({label:location.hash})", True),
        (
            "function convert(a){return a} function output(s){node.innerHTML=s} output(convert(location.hash))",
            True,
        ),
        (
            "window.addEventListener('message', event => { node.innerHTML=event.data })",
            True,
        ),
        ("function render(item){node.innerHTML=item}", False),
        ("function render(item){node.innerHTML=item} render('fixed')", False),
        (
            "(function({label: x}) { node.innerHTML=x })({label:'fixed',other:location.hash})",
            False,
        ),
        ("window.addEventListener('message', e => {node.innerHTML=e.type})", False),
        (
            "function render(item){node.innerHTML = DOMPurify.sanitize(item)} render(location.hash)",
            False,
        ),
        ("function render(item){node.textContent=item} render(location.hash)", False),
    ],
)
def test_call_parameter_boundary(source, expected):
    report = analyze(Snapshot("sample", files={"view.js": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    assert bool(hits) == expected
    assert all(not f.verified and f.verification == "PARTIAL_PATH" for f in hits)
    assert all(
        any("parameter" in e.indicator for e in f.supporting_evidence) for f in hits
    )


@pytest.mark.parametrize(
    "ext,source,source_line,sink_line",
    [
        (
            "js",
            'document.write("<OPTION value=1>"+document.location.href.substring(document.location.href.indexOf("default=")+8)+"</OPTION>");',
            1,
            1,
        ),
        (
            "tsx",
            (
                "const fragment = document.location.hash.substring(1);\n"
                "const markup = {__html: fragment};\n"
                "const props = {dangerouslySetInnerHTML: markup};\n"
                "React.createElement('div', props);"
            ),
            1,
            4,
        ),
        (
            "tsx",
            (
                "function View({html}: {html: string}) {\n"
                "  return <div dangerouslySetInnerHTML={{__html: html}} />;\n"
                "}\nView({html: document.location.search});"
            ),
            4,
            2,
        ),
        (
            "tsx",
            (
                "function TestComponent2(foo) {\n"
                "  let params = {smth: 'test123', dangerouslySetInnerHTML: {__html: foo.bar},a:b};\n"
                "  return React.createElement('div', params);\n}"
            ),
            None,
            None,
        ),
        ("tsx", "<div dangerouslySetInnerHTML={{__html: 'fixed'}} />", None, None),
        (
            "tsx",
            "<div dangerouslySetInnerHTML={{__html: sanitize(document.location.href)}} />",
            None,
            None,
        ),
        (
            "tsx",
            (
                "const data = {__html: document.location.href}; const alias = data; "
                "data.__html = 'fixed'; <div dangerouslySetInnerHTML={alias} />;"
            ),
            None,
            None,
        ),
        (
            "tsx",
            "<div dangerouslySetInnerHTML={{__html: document.location.href, ...unknown}} />",
            None,
            None,
        ),
        (
            "tsx",
            (
                "const props = {dangerouslySetInnerHTML: {__html: location.hash}}; "
                "<div dangerouslySetInnerHTML={props.dangerouslySetInnerHTML} />;"
            ),
            1,
            1,
        ),
    ],
)
def test_browser_markup_provenance(ext, source, source_line, sink_line):
    report = analyze(Snapshot("case", files={f"view.{ext}": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    if sink_line is None:
        assert not hits
        return
    assert len(hits) == 1
    hit = hits[0]
    assert hit.evidence.line == sink_line
    assert hit.verification == "PARTIAL_PATH"
    assert any(
        evidence.line == source_line
        and evidence.indicator == "browser-controlled value"
        for evidence in hit.supporting_evidence
    )


def test_relay_response_fields_exclude_refetch_and_metadata():
    source = """import { useRefetchableFragment, usePaginationFragment, useLazyLoadQuery as query } from 'react-relay';
const [data, refetch] = useRefetchableFragment(fragment, key);
const [, skipped] = useRefetchableFragment(fragment, key);
const {data: page, hasNext} = usePaginationFragment(fragment, key);
const result = query(request, {});
<div dangerouslySetInnerHTML={{__html: data}} />;
<div dangerouslySetInnerHTML={{__html: refetch}} />;
<div dangerouslySetInnerHTML={{__html: skipped}} />;
<div dangerouslySetInnerHTML={{__html: page}} />;
<div dangerouslySetInnerHTML={{__html: hasNext}} />;
<div dangerouslySetInnerHTML={{__html: result.comments[0].text}} />;
"""
    report = analyze(Snapshot("case", files={"view.tsx": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    observed = {
        (f.evidence.line, e.line)
        for f in hits
        for e in f.supporting_evidence
        if e.indicator == "Relay response data"
    }
    assert observed == {(6, 2), (9, 4), (11, 5)}
    assert len(hits) == 3


def test_relay_source_requires_unshadowed_relay_import():
    source = """import { useFragment } from 'react-relay';
import { useLazyLoadQuery } from './local';
function render(useFragment) {
    return <div dangerouslySetInnerHTML={{__html: useFragment(query, key)}} />;
}
<div dangerouslySetInnerHTML={{__html: useLazyLoadQuery(query, {})}} />;
"""
    report = analyze(Snapshot("case", files={"view.tsx": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)


def test_browser_string_transforms_preserve_only_modeled_sources():
    source = """const raw = document.location.href;
document.write(raw.valueOf());
document.write(raw.sup());
document.write(raw.toUpperCase());
document.write(raw.trimLeft());
document.write(String(raw));
document.write(raw.charCodeAt(0));
document.write(escape(raw));
document.write(String.fromCharCode(raw));
document.write('fixed'.toUpperCase(raw));
document.write(String('fixed'));
"""
    report = analyze(Snapshot("case", files={"view.js": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    assert {f.evidence.line for f in hits} == {2, 3, 4, 5, 6}
    assert all(
        any(
            e.line == 1 and e.indicator == "browser-controlled value"
            for e in f.supporting_evidence
        )
        for f in hits
    )


@pytest.mark.parametrize(
    "source",
    [
        "import String from './local'; document.write(String(location.hash));",
        "function view(String) { document.write(String(location.hash)); }",
        "const {String} = helpers; document.write(String(location.hash));",
    ],
)
def test_browser_string_conversion_requires_global_binding(source):
    report = analyze(Snapshot("case", files={"view.js": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)


@pytest.mark.parametrize(
    "name,source,lines",
    [
        (
            "view.js",
            """this.addEventListener('message', function({data, origin}) {
    document.write(data);
    document.write(origin);
});
this.addEventListener('message', ({data: payload}) => document.write(payload));
""",
            {2, 5},
        ),
        (
            "view.html",
            "<script>this.addEventListener('message', ({data}) => node.innerHTML = data);</script>",
            {1},
        ),
        (
            "view.html",
            """<script type="module">this.addEventListener('message', ({data}) => document.write(data));</script>""",
            set(),
        ),
        (
            "view.js",
            "export {}; this.addEventListener('message', ({data}) => document.write(data));",
            set(),
        ),
        (
            "view.js",
            "module.exports = {}; this.addEventListener('message', ({data}) => document.write(data));",
            set(),
        ),
        (
            "view.js",
            "this.addEventListener('message', ({data}) => node.innerHTML = data);",
            set(),
        ),
        (
            "view.js",
            "function attach() { this.addEventListener('message', ({data}) => document.write(data)); }",
            set(),
        ),
        (
            "view.js",
            """window.onmessage = e => {
    if (e.origin !== "https://example.invalid") return;
    document.write(e.data);
};
window.onmessage = e => {
    if (trustedOrigins.includes(e.origin)) document.write(e.data);
};
function unbound({data}) { document.write(data); }
window.addEventListener('message', unbound.bind(null, {}));
""",
            set(),
        ),
    ],
)
def test_browser_global_message_data_binding(name, source, lines):
    report = analyze(Snapshot("case", files={name: source}), "standard")
    hits = [finding for finding in report.findings if finding.id == "RA-DOM-CONTEXT"]
    assert {finding.evidence.line for finding in hits} == lines
    assert all(
        any(e.indicator == "browser message data" for e in finding.supporting_evidence)
        for finding in hits
    )


def test_bound_message_event_uses_only_unbound_slot():
    source = """function install() {
    function handler(first, second, /* event */ {data: payload}, extra) {
        document.write(first.data);
        document.write(second.data);
        document.write(payload);
        document.write(extra.data);
    }
    window.addEventListener('message', handler.bind(null, /* static */ {data:'fixed'}, [1]));
}"""
    hits = [
        f
        for f in analyze(Snapshot("case", files={"a.js": source}), "standard").findings
        if f.id == "RA-DOM-CONTEXT"
    ]
    assert [f.evidence.line for f in hits] == [5]
    assert {(e.line, e.indicator) for e in hits[0].supporting_evidence} >= {
        (8, "browser message data"),
        (2, "callback parameter"),
    }


@pytest.mark.parametrize(
    "argument", ["value", "...items", "{data: getValue()}", "[...values]"]
)
def test_dynamic_message_bind_is_unknown(argument):
    source = f"""function handler(x, event) {{ document.write(event.data); }}
window.addEventListener('message', handler.bind(null, {argument}));"""
    report = analyze(Snapshot("case", files={"a.js": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)


@pytest.mark.parametrize(
    "prefix",
    [
        "handler = replace;",
        "function shadow(handler) {}",
        "function elsewhere() { function handler() {} }",
    ],
)
def test_ambiguous_message_handler_is_unknown(prefix):
    source = (
        prefix
        + """
function handler(event) { document.write(event.data); }
window.addEventListener('message', handler.bind(null));"""
    )
    report = analyze(Snapshot("case", files={"a.js": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)


@pytest.mark.parametrize(
    "prefix,expected",
    [
        ("import {fetchQuery as query} from 'react-relay';", {3}),
        ("import {fetchQuery as query} from 'other';", set()),
        ("import type {fetchQuery as query} from 'react-relay';", set()),
        ("function query() { return local; }", set()),
        (
            "import {fetchQuery as query} from 'react-relay'; function scope(query) {",
            set(),
        ),
    ],
)
def test_only_relay_next_response_is_external(prefix, expected):
    source = (
        prefix
        + """
query(env, q).subscribe({
    next(data, extra) { document.write(data.user);
        document.write(extra.user); },
    error(err) { document.write(err.user); },
    complete(result) { document.write(result.user); }
});
local.subscribe({next(data) { document.write(data.user); }});
query(env, q).subscribe({next(data) { document.write(data.user); }, ...other});
document.write(query(env, q));"""
        + ("}" if prefix.endswith("{") else "")
    )
    report = analyze(Snapshot("case", files={"a.tsx": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    assert {f.evidence.line for f in hits} == expected
    for hit in hits:
        assert {(e.line, e.indicator) for e in hit.supporting_evidence} >= {
            (2, "Relay response data"),
            (3, "next response parameter"),
        }


def test_global_this_message_rejects_untrusted_origin():
    source = """this.addEventListener('message', e => {
    if (e.origin !== 'https://trusted.example') return;
    document.write(e.data);
});"""
    report = analyze(Snapshot("case", files={"guard.js": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)


@pytest.mark.parametrize(
    "body,lines",
    [
        ("if (e.origin !== 'null') return;\ndocument.write(e.data);", {3}),
        (
            "if (e.origin !== 'https://trusted.example') return;\nwindow.addEventListener('message', other => document.write(other.data));",
            {3},
        ),
        ("document.write(e.data);", {2}),
        (
            "document.write(e.data);\nif (e.origin !== 'https://trusted.example') return;\ndocument.write(e.data);",
            {2},
        ),
        (
            "if (other.origin !== 'https://trusted.example') return;\ndocument.write(e.data);",
            {3},
        ),
        (
            "if (enabled) { if (e.origin !== 'https://trusted.example') return; }\ndocument.write(e.data);",
            {3},
        ),
        (
            "if (e.origin != 'https://trusted.example') return;\ndocument.write(e.data);",
            {3},
        ),
        ("if (e.origin !== configuredOrigin) return;\ndocument.write(e.data);", {3}),
        (
            "if (e.origin !== 'https://trusted.example') { if (enabled) return; }\ndocument.write(e.data);",
            {3},
        ),
        (
            "if (e.origin !== 'https://trusted.example') return document.write(e.data);\ndocument.write(e.data);",
            {2},
        ),
        (
            "e = other;\nif (e.origin !== 'https://trusted.example') return;\ndocument.write(e.data);",
            {4},
        ),
        (
            "if ('https://trusted.example' !== e.origin) { return; }\nif (enabled) document.write(e.data);\ndocument.write(location.hash);",
            {4},
        ),
    ],
)
def test_message_origin_guard_scope(body, lines):
    source = f"this.addEventListener('message', e => {{\n{body}\n}});"
    report = analyze(Snapshot("case", files={"guard.js": source}), "standard")
    hits = [f for f in report.findings if f.id == "RA-DOM-CONTEXT"]
    assert {f.evidence.line for f in hits} == lines


@pytest.mark.parametrize(
    "source",
    [
        """function sibling() { function handler(e) { document.write(e.data); } }
window.addEventListener('message', handler.bind(null));""",
        """function handler(e) { document.write(e.data); }
function install(window) { window.addEventListener('message', handler.bind(null)); }""",
    ],
)
def test_bound_message_requires_visible_handler_and_browser_window(source):
    report = analyze(Snapshot("case", files={"a.js": source}), "standard")
    assert not any(f.id == "RA-DOM-CONTEXT" for f in report.findings)
