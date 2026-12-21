"""Read synthetic Python as text. Never import or run the sample applications."""

import ast
import hashlib

import pytest

from repoaudit.models import Report
from repoaudit.python_web_flow import inspect_python

HEADER = """from flask import request
from plugin import make_converter as factory
import urllib.parse
v = request.args.get('field')
"""


def check(program: str) -> Report:
    source = HEADER + program
    result = Report(
        repository="sample", commit_sha="0" * 40, revision_kind="test", configuration={}
    )
    inspect_python("app.py", source, ast.parse(source), result)
    assert not result.checks
    for finding, flow in zip(result.findings, result.flows, strict=True):
        assert flow.path == [*finding.supporting_evidence, finding.evidence]
        assert finding.verification == flow.verification
        for ev in flow.path:
            text = source.split("\n")[ev.line - 1]
            assert ev.file == "app.py" and ev.column
            assert ev.digest == hashlib.sha256(text.encode()).hexdigest()
    return result


@pytest.mark.parametrize(
    "code",
    [
        "open(factory().transform(v))",
        "service=factory()\nresult=service.transform(v)\nopen(result)",
        "import addon as ext\nobj=ext.Codec()\nopen(obj.convert(v))",
        "import addon.submodule\nobj=addon.submodule.new()\nopen(obj.convert(v))",
        "x=factory().name(v)\nif '../' in x: raise ValueError()\nopen(x)",
    ],
)
def test_uncertain_return_reaches_actual_file_operation(code):
    r = check(code)
    assert len(r.findings) == 1
    f = r.findings[0]
    assert f.id == "RA-WEB-PATH" and f.weaknesses == ["CWE-22"]
    assert f.evidence.line == len((HEADER + code).splitlines())
    assert f.verification == "PARTIAL_PATH" and f.confidence == "LOW"
    assert any(
        ev.indicator.startswith("Unresolved method result")
        for ev in f.supporting_evidence
    )
    assert "transform(" not in r.model_dump_json()


@pytest.mark.parametrize(
    "code",
    [
        "factory().transform(v)",
        "open(factory().transform('fixed'))",
        "out=factory().transform(v)\nout='fixed'\nopen(out)",
        "factory().transform(v)\nopen('fixed')",
        "from pathlib import Path\np=Path('assets') / factory().transform(v)",
        "import plugin\nopen(plugin.transform(v))",
        "def factory(): return thing\nopen(factory().transform(v))",
        "open(factory().other(factory().transform(v)))",
        "open(factory().transform('fixed', v))",
        "open(unknown.transform(v))",
    ],
)
def test_no_standalone_factory_signal_or_unbounded_unknown_edges(code):
    assert not check(code).findings


def checks(quote: str) -> list[str]:
    return [
        f"v.startswith({quote!r})",
        f"v.endswith({quote!r})",
        f"{quote!r} not in v[1:-1]",
    ]


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("sink", ["exec", "eval", "builtins.exec"])
def test_single_literal_constraint_is_independent_of_predicate_order(quote, sink):
    terms = checks(quote)
    combined = " and ".join(reversed(terms))
    body = f"import builtins\nif not ({combined}): raise ValueError()\n{sink}(v)"
    assert not check(body).findings
    guards = "".join(f"if not ({x}): raise ValueError()\n" for x in terms)
    assert not check(f"import builtins\n{guards}{sink}(v)").findings


@pytest.mark.parametrize(
    "bad",
    [
        'not v.startswith("\'") or not v.endswith("\'")',
        'not v.startswith("\'") or not v.endswith(\'"\') or "\'" in v[1:-1]',
        'not v.startswith("\'") or not other.endswith("\'") or "\'" in v[1:-1]',
        'not v.startswith("\'") and not v.endswith("\'") and "\'" in v[1:-1]',
        'not v.startswith("\'") or not v.endswith("\'") or "\'" in v[2:-1]',
        'not v.startswith("\'") or not v.endswith("\'") or "\'" in v[1:-1:2]',
        'not v.startswith("\'", 1) or not v.endswith("\'") or "\'" in v[1:-1]',
    ],
)
def test_incomplete_constraint_keeps_the_finding(bad):
    f = check(f"if {bad}: raise ValueError()\nexec(v)").findings
    assert len(f) == 1 and f[0].weaknesses == ["CWE-94"]


GUARD = """if not v.startswith("'") or not v.endswith("'") or "'" in v[1:-1]:
    raise ValueError()
"""


@pytest.mark.parametrize(
    ("body", "cwe"),
    [
        ("v=request.headers['other']\nexec(v)", 94),
        ("exec(urllib.parse.unquote(v))", 94),
        ("v=urllib.parse.unquote(v)\nexec(v)", 94),
        ("exec(v + request.args.get('second'))", 94),
        ("open(v)", 22),
        ("eval(v[1:-1])", 95),
    ],
)
def test_constraint_does_not_survive_reassignment_transform_or_other_sink(body, cwe):
    f = check(GUARD + body).findings
    assert len(f) == 1 and f[0].weaknesses == [f"CWE-{cwe}"]


def test_guard_must_dominate_the_sink_and_terminate():
    assert check(GUARD.replace("raise ValueError()", "pass") + "exec(v)").findings
    nested = "if flag:\n" + "".join("    " + line + "\n" for line in GUARD.splitlines())
    assert check(nested + "exec(v)").findings
    assert check("eval(v)").findings[0].weaknesses == ["CWE-95"]
