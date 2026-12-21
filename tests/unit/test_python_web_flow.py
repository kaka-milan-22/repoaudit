"""Only parse inert strings. No web framework, process or network is invoked."""

import ast
import hashlib

import pytest

from repoaudit import python_web_flow as web
from repoaudit.models import Report


def inspect(source: str) -> Report:
    report = Report(
        repository="sample",
        revision_kind="synthetic",
        commit_sha="0" * 40,
        configuration={},
    )
    web.inspect_python("app.py", source, ast.parse(source), report)
    for finding, flow in zip(report.findings, report.flows, strict=True):
        assert finding.evidence == flow.sink
        assert finding.supporting_evidence == flow.path[:-1]
        assert finding.verification == flow.verification
        assert finding.verified is False and finding.reachability == "UNKNOWN"
        for ev in flow.path:
            line = source.split("\n")[ev.line - 1].rstrip("\r")
            assert ev.digest == hashlib.sha256(line.encode()).hexdigest()
            assert ev.file == "app.py" and ev.column and ev.column <= len(line)
    return report


PREFIX = """from flask import request as incoming
import requests as http, pickle, yaml, subprocess, os
from pathlib import Path
from codecs import open as read_file
v = incoming.args.get("field")
"""


@pytest.mark.parametrize(
    ("rule", "cwe", "positive", "negative"),
    [
        ("PATH", 22, "read_file(v)", "read_file('fixed')"),
        ("PATH", 22, "open(f'data/{v}')", "open('fixed', encoding=v)"),
        ("PATH", 22, "(Path('base') / v).read_bytes()", "Path('fixed').write_text(v)"),
        ("COMMAND", 78, "subprocess.run(v, shell=True)", "subprocess.run(['echo',v])"),
        (
            "COMMAND",
            78,
            "subprocess.run(['sh','-c',v])",
            "subprocess.run(['sh','-c','fixed',v])",
        ),
        ("COMMAND", 78, "os.system(v)", "logger.system(v)"),
        (
            "SQL",
            89,
            "db.execute(f'SELECT label FROM items WHERE label={v}')",
            "db.execute('SELECT label FROM items WHERE label=?',(v,))",
        ),
        ("SQL", 89, "conn.cursor().execute(v)", "task.execute(v)"),
        ("SSRF", 918, "http.get(v)", "http.get('https://example.invalid/',params=v)"),
        (
            "SSRF",
            918,
            "http.Session().get(url=v)",
            "http.get(f'https://example.invalid/{v}')",
        ),
        ("CODE", 94, "exec(v)", "exec('x = 1')"),
        ("CODE", 94, "compile(v, 'snippet', 'exec')", "compile('x',v,'exec')"),
        ("EVAL", 95, "eval(v)", "eval('3')"),
        ("DESERIALIZATION", 502, "pickle.loads(v)", "pickle.loads(b'fixed')"),
        (
            "DESERIALIZATION",
            502,
            "yaml.load(v, Loader=yaml.Loader)",
            "yaml.load(v, Loader=yaml.SafeLoader)",
        ),
    ],
)
def test_sensitive_operand(rule, cwe, positive, negative):
    report = inspect(PREFIX + positive)
    assert [(f.id, f.weaknesses) for f in report.findings] == [
        ("RA-WEB-" + rule, [f"CWE-{cwe}"])
    ]
    assert report.flows[0].verification == "STATIC_PATH_VERIFIED"
    assert not inspect(PREFIX + negative).findings


def test_alias_binding_field_return_and_multiple_sources():
    r = inspect(
        PREFIX
        + """
def wrap(*, source):
    return 'images/' + source
def render(value):
    return open(value)
route=wrap
obj=Record()
obj.path=route(source=v)
obj.other='safe'
render(obj.path)
render(obj.other)
render(incoming.headers['label'])
"""
    )
    assert len(r.findings) == 2
    assert r.findings[0].evidence == r.findings[1].evidence
    assert r.findings[0].fingerprint != r.findings[1].fingerprint
    assert any(e.indicator == "Return" for e in r.findings[0].supporting_evidence)


def test_guarded_rewrite_and_overwrite():
    r = inspect(
        PREFIX
        + """
if '../' in v:
    raise ValueError()
open(v)
v='fixed'
open(v)"""
    )
    assert len(r.findings) == 1
    assert r.findings[0].verification == "PARTIAL_PATH"
    assert any("Guard" in x.indicator for x in r.flows[0].path)


@pytest.mark.parametrize(
    "program",
    [
        "if v not in ('one','two'):\n    raise ValueError()\nopen(v)",
        "root=Path('data').resolve()\np=(root / v).resolve()\nif not p.is_relative_to(root):\n    raise ValueError()\np.read_bytes()",
        "d={'red':v,'blue':'fixed'}\nopen(d['blue'])",
        "d={}\nd['file']=v\nd['file']='fixed'\nopen(d['file'])",
        "arr=['first', v, 'last']\narr.pop(0)\nopen(arr[1])",
        "if 3*7>4:\n    p='x'\nelse:\n    p=v\nopen(p)",
        "key='ab'[1]\nmatch key:\n    case 'a': p=v\n    case _: p='fixed'\nopen(p)",
        "def open(x): return x\nopen(v)",
        "def route(request: str):\n    open(request.args['field'])",
        "def route(v):\n    open(v)\nroute('fixed')",
    ],
)
def test_no_taint_to_sink(program):
    assert not inspect(PREFIX + program).findings


def test_source_keys_loop_exit_and_config_fields():
    r = inspect(
        PREFIX
        + """
import configparser
p = ''
for field in incoming.headers.keys():
    if field:
        p=field
        break
data=configparser.ConfigParser()
data.set('paths','row',p)
data.set('paths','other','fixed')
open(data.get('paths','row'))
open(data.get('paths','other'))
"""
    )
    assert len(r.findings) == 1
    assert r.flows[0].source.line == 9


def test_unknown_request_adapter_is_not_verified():
    r = inspect(
        PREFIX
        + "request_view=wrap(incoming)\nopen(request_view.get_query_parameter('name'))"
    )
    assert r.findings[0].verification == "PARTIAL_PATH"


def test_unicode_multiple_locations_and_no_original_text():
    sample = "λ='DONT_COPY_THIS_MARKER'; open(v); open(v)"
    r = inspect(PREFIX + sample)
    assert [f.evidence.column for f in r.findings] == [
        sample.index("open") + 1,
        sample.rindex("open") + 1,
    ]
    assert "DONT_COPY_THIS_MARKER" not in r.model_dump_json()


def test_explicitly_bounded(monkeypatch):
    monkeypatch.setattr(web, "MAX_HITS", 2)
    r = inspect(PREFIX + "open(v); open(v); open(v)")
    assert len(r.findings) == 2
    assert r.metadata["python_web_flow"]["incomplete"] == 1
    assert (
        r.checks[0].status == "FAILED"
        and r.checks[0].failure_kind == "RESOURCE_LIMIT_EXCEEDED"
    )


def test_field_budget_and_recursion():
    for body in (
        "a=" + repr(list(range(web.MAX_FIELDS + 1))),
        "def f(x): return f(x)\nf(v)",
    ):
        r = inspect(PREFIX + body)
        assert r.checks and r.checks[0].status == "FAILED"
        assert r.metadata["python_web_flow"]["budget_gaps"]


@pytest.mark.parametrize(
    "body",
    [
        "True or open(v)",
        "False and open(v)",
        "open('fixed' or v)",
        "open('fixed'.format(v))",
        "open('{{}}'.format(v))",
        "open('{0}'.format('fixed', v))",
        "open('{label}'.format(label='fixed', other=v))",
        "open('fixed'.replace('missing', v))",
        "open('fixed'.replace('fixed', v, 0))",
        "m={'x': v}\ndel m['x']\nopen(m.get('x','fixed'))",
        "m={'x': v}\nother=m\nother.clear()\nopen(m.get('x','fixed'))",
        "m={'x': v}\nm.pop('x')\nopen(m.get('x','fixed'))",
        "m={'x': v}\nm.update(x='constant')\nopen(m.get('x'))",
        "m={}\nm.update(incoming.args)\ndel m['x']\nopen(m.get('x','fixed'))",
        "m={}\nm.update(incoming.args,x='fixed')\nopen(m['x'])",
        "while False:\n    open(v)",
        "while True:\n    break\nelse:\n    open(v)",
        "while True:\n    continue\nopen(v)",
    ],
)
def test_infeasible_or_unused_data_is_not_propagated(body):
    assert not inspect(PREFIX + body).findings


@pytest.mark.parametrize(
    "body",
    [
        "False or open(v)",
        "True and open(v)",
        "open('' or v)",
        "open('{}'.format(v))",
        "open('{1}'.format('fixed', v))",
        "open('{label}'.format(label=v, other='fixed'))",
        "open('item'.replace('item', v))",
        "m={'x': v}\nopen(m.pop('x'))",
        "m={}\nold=m\nold.update({'x':v})\nopen(m.get('x'))",
        "m={}\nm.update(x=v)\nopen(m['x'])",
    ],
)
def test_used_values_are_propagated(body):
    result = inspect(PREFIX + body)
    assert [(x.id, x.verification) for x in result.findings] == [
        ("RA-WEB-PATH", "STATIC_PATH_VERIFIED")
    ]


@pytest.mark.parametrize(
    "body",
    [
        "condition and open(v)",
        "open(template.format(v))",
        "open(template.replace('example', v))",
        "m={'x':'constant'}\nm.update(incoming.args)\nopen(m.get('x'))",
        "m={}\nm.update(incoming.args)\nopen(m['x'])",
        "m={'x':v}\nopen(m.get(key))",
        "while condition:\n    open(v)",
        "while condition:\n    filename=v\n    continue\nelse:\n    open(filename)",
        "while True:\n    filename=v\n    break\nopen(filename)",
    ],
)
def test_conditional_execution_or_unknown_transform_is_partial(body):
    result = inspect(PREFIX + body)
    assert [(x.id, x.verification) for x in result.findings] == [
        ("RA-WEB-PATH", "PARTIAL_PATH")
    ]
