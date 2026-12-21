"""Inert API-call fixtures, no cryptographic operations or compilation."""

from hashlib import sha256

import pytest

from repoaudit.go_quality import LEGACY_API, inspect_go
from repoaudit.models import Report


def check(source, *, rules=True, flow=True):
    r = Report(
        repository="synthetic",
        commit_sha="",
        revision_kind="snapshot",
        configuration={},
    )
    inspect_go("input.go", source, r, enable_flow=flow, enable_rules=rules)
    assert not r.flows
    return r.findings


@pytest.mark.parametrize(("api", "arity"), LEGACY_API.items())
def test_exact_go_import_and_direct_call_only(api, arity):
    pkg, method = api.rsplit(".", 1)
    line = "  _ = lib." + method + "(" + ",".join("v" for _ in range(arity)) + ")"
    template = (
        'package example\nimport lib "' + pkg + '"\nfunc use() {\n' + line + "\n}"
    )
    for flow in [True, False]:
        (f,) = check(template, flow=flow)
        assert f.weaknesses == ["CWE-327"] and f.verification == "STRUCTURAL_MATCH"
        assert api in f.title and f.supporting_evidence[0].line == 2
        assert (
            f.evidence.line == 4
            and f.evidence.digest == sha256(line.encode()).hexdigest()
        )
    assert not check(template, rules=False)
    assert not check(template.replace(pkg, "example.org/" + pkg))
    assert not check(template.replace("use()", "use(lib Other)"))
    assert not check(template.replace(line, "lib := mock()\n" + line))
    assert not check(template.replace(line, "// " + line))
    assert not check(template.replace(line, "_ = lib." + method))
    assert not check(template.replace(line, "_ = lib." + method + "()"))


def test_legacy_constructor_nested_receiver_no_general_cipher_warning():
    src = 'package test\nimport "crypto/cipher"\nfunc fn(){ cipher.NewOFB(b,iv).XORKeyStream(dst,src) }'
    assert len(check(src)) == len(check(src, flow=False)) == 1
    assert not check(src.replace("NewOFB", "NewCTR"))
    assert not check(src.replace('import "crypto/cipher"', 'import . "crypto/cipher"'))


@pytest.mark.parametrize("flow", [False, True])
def test_global_initializer_and_named_result_shadow(flow):
    prefix = 'package sample\nimport lib "crypto/des"\n'
    assert len(check(prefix + "var v, err = lib.NewCipher(k)", flow=flow)) == 1
    assert not check(
        prefix + "func f()(lib Mock){ _ = lib.NewCipher(k); return }", flow=flow
    )


@pytest.mark.parametrize("flow", [False, True])
def test_immediate_and_named_closure_bindings(flow):
    prefix = 'package sample\nimport old "crypto/des"\n'
    source = (
        prefix + "var a = func() T { result,_:=old.NewCipher(key);return result }()"
    )
    assert len(check(source, flow=flow)) == 1
    assert not check(
        prefix + "func g(){ func()(old Mock){ _=old.NewCipher(k); return }() }",
        flow=flow,
    )
    assert (
        len(
            check(
                prefix + "func g(){ run:=func(){old.NewCipher(k)}; run() }", flow=flow
            )
        )
        == 1
    )
