import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze


def hits(source, name="view.js"):
    report = analyze(Snapshot("case", files={name: source}), "standard")
    return {f.evidence.line for f in report.findings if f.id == "RA-DOM-CONTEXT"}


@pytest.mark.parametrize(
    "body,expected",
    [
        ("if (rx.test(v)) { el.innerHTML=v; } else { el.innerHTML=v; }", {3}),
        ("if (!rx.test(v)) { el.innerHTML=v; }", set()),
        ("if (!rx.test(other)) { el.innerHTML=v; }", {3}),
        ("if (!rx.test(v)) { v=window.name; el.innerHTML=v; }", {3}),
        ("if (enabled) { if (rx.test(v)) return; } el.innerHTML=v;", {3}),
        ("if (!rx.test(v)) { el.innerHTML='<script>'+v+'</script>'; }", {3}),
        ("if (rx.exec(v) == null) el.innerHTML=v; else el.innerHTML=v;", {3}),
        ("if (!rx.test(v)) el.innerHTML=v; else\nel.innerHTML=v;", {4}),
        ("if (rx.test(v)) el.innerHTML=v; else\nel.innerHTML=v;", {3}),
        ("if (rx.test(v) == null) el.innerHTML=v;", {3}),
    ],
)
def test_window_name_branch(body, expected):
    source = (
        """function view() { let v=window.name;
const rx=/[<>'"&]/;
"""
        + body
        + "\n}"
    )
    assert hits(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "function view(window) { el.innerHTML=window.name; }",
        "import window from './other'; el.innerHTML=window.name;",
    ],
)
def test_local_window(source):
    assert not hits(source)


def test_partial_replacement_keeps_text_evidence():
    source = r"""function quotes(s) { return s.replace(/'/g, '%27'); }
const v=window.name;
el.innerHTML='<p>'+quotes(v)+'</p>';
el.innerHTML='<p>'+quotes('constant')+'</p>';
el.innerHTML=v.replace(/<\w+/g, '');
el.innerHTML='constant'.replace(/<\w+/g, '');
"""
    assert hits(source) == {3, 5}


@pytest.mark.parametrize(
    "mutation,state,registration,expected",
    [
        ("react-relay", "react", "run({onCompleted: r => set(r.value)});", {8}),
        ("./local", "react", "run({onCompleted: r => set(r.value)});", set()),
        ("react-relay", "./local", "run({onCompleted: r => set(r.value)});", set()),
        ("react-relay", "react", "run({onError: r => set(r.value)});", set()),
        ("react-relay", "react", "run({onCompleted: r => other(r.value)});", set()),
        ("react-relay", "react", "run({onCompleted: r => set('fixed')});", set()),
        ("react-relay", "react", "run({onCompleted: r => set(r), ...opts});", set()),
        ("react-relay", "react", "sub({onNext: r => set(r)});", {8}),
        ("react-relay", "react", "sub({onCompleted: r => set(r)});", set()),
    ],
)
def test_relay_state_registration(mutation, state, registration, expected):
    source = f"""import {{useMutation as mutate,useSubscription as sub}} from '{mutation}';
import {{useState as state}} from '{state}';
function View() {{
const [run]=mutate(q);
const [shown,set]=state('');
const [unused,other]=state('');
{registration}
return <b dangerouslySetInnerHTML={{{{__html:shown}}}} />;
}}"""
    assert hits(source, "view.tsx") == expected


def test_location_requires_string_coercion():
    source = """document.write(document.location);
document.write(String(document.location));
document.write('prefix' + document.location);
document.write(document.location === someObject);
document.write(document.location.pathname);
document.write(String.fromCharCode(document.location.href));
document.write(document.location.href.charCodeAt(0));
document.write(escape(document.location.href));"""
    assert hits(source) == {1, 2, 3}


@pytest.mark.parametrize(
    "source",
    [
        "function view(document) { node.innerHTML=document.location; }",
        "import document from './local'; node.innerHTML=document.location;",
        "function view(String) { document.write(String(document.location)); }",
    ],
)
def test_location_shadowed_globals(source):
    assert not hits(source)
