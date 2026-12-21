"""Static Go samples only. The source bytes are never compiled or executed."""

import hashlib

import pytest

from repoaudit import go_quality
from repoaudit.models import Report


def fixture(body: str) -> str:
    return f"""package sample
import (
    "bytes"
    "crypto/tls"
    "database/sql"
    "encoding/json"
    "fmt"
    "html"
    netweb "net/http"
    "os"
    "os/exec"
    fs "path/filepath"
    "strings"
)
func local(v string) string {{ return fs.Join("public", v) }}
func serve(w netweb.ResponseWriter, r *netweb.Request, conn *sql.DB) {{
    value := r.URL.Query().Get("demo")
    {body}
}}
"""


def report():
    return Report(
        repository="synthetic", commit_sha="x", revision_kind="local", configuration={}
    )


def inspect(body, **kwargs):
    r = report()
    go_quality.inspect_go("app.go", fixture(body), r, **kwargs)
    assert r.metadata["go_quality"]["analyzed"] == 1
    return r


@pytest.mark.parametrize(
    ("rule", "cwe", "unsafe", "safe"),
    [
        ("PATH", 22, "os.Open(local(value))", "os.Open(local(fs.Base(value)))"),
        (
            "PATH",
            22,
            "os.WriteFile(value, data, 0)",
            'os.WriteFile("public", []byte(value), 0)',
        ),
        (
            "PATH",
            22,
            "os.Open(fs.Clean(value))",
            "if !fs.IsLocal(value) { return }; os.Open(value)",
        ),
        (
            "PATH",
            22,
            'os.Open(r.Header.Get("name"))',
            "os := NewStore(); os.Open(value)",
        ),
        ("PATH", 22, "os.ReadFile(r.URL.Path)", "if false { os.ReadFile(value) }"),
        (
            "PATH",
            22,
            "if ok { os.Open(value) }",
            'if ok { value := "fixed"; os.Open(value) }',
        ),
        (
            "PATH",
            22,
            'a := map[string]string{"input": value}; os.Open(a["input"])',
            'a := map[string]string{"input": value}; os.Open(a["other"])',
        ),
        (
            "PATH",
            22,
            "var user struct{File string}; json.NewDecoder(r.Body).Decode(&user); os.Open(user.File)",
            "var user struct{File string}; json.NewDecoder(localReader).Decode(&user); os.Open(user.File)",
        ),
        (
            "COMMAND",
            78,
            'exec.Command("sh", "-c", value).Output()',
            'exec.Command("echo", value).Output()',
        ),
        (
            "COMMAND",
            78,
            "exec.CommandContext(ctx, value).Run()",
            'exec.CommandContext(ctx, "echo", value).Run()',
        ),
        (
            "COMMAND",
            78,
            "cmd := exec.Command(value); cmd.Start()",
            "_ = exec.Command(value)",
        ),
        (
            "COMMAND",
            78,
            "exec.Command(value).Run()",
            "if !allowed[value] {return}; exec.Command(value).Run()",
        ),
        (
            "COMMAND",
            78,
            "exec.Command(value).Output()",
            'cmd:=exec.Command(value); cmd.Path="fixed"; cmd.Output()',
        ),
        ("SQL", 89, 'conn.Query("SELECT " + value)', 'conn.Query("SELECT ?", value)'),
        (
            "SQL",
            89,
            'conn.ExecContext(ctx,fmt.Sprintf("SELECT %s",value))',
            'conn.ExecContext(ctx, "SELECT ?", value)',
        ),
        (
            "SQL",
            89,
            "var buf bytes.Buffer; buf.WriteString(value); conn.Query(buf.String())",
            "var buf bytes.Buffer; buf.WriteString(value); buf.Reset(); conn.Query(buf.String())",
        ),
        (
            "SQL",
            89,
            "q:=struct{Term string}{Term:value};conn.Query(q.Term)",
            'q:=struct{Term string}{Term:value};q.Term="default";conn.Query(q.Term)',
        ),
        (
            "SSRF",
            918,
            "netweb.Get(value)",
            'netweb.Get("https://example.invalid/users/"+value)',
        ),
        (
            "SSRF",
            918,
            'netweb.Post(value,"text/plain",nil)',
            'netweb.Post("https://example.invalid","text/plain",strings.NewReader(value))',
        ),
        (
            "SSRF",
            918,
            'netweb.Get("https://"+value)',
            'netweb.Get(fmt.Sprintf("https://example.invalid/%s",value))',
        ),
        (
            "SSRF",
            918,
            "client:=&netweb.Client{};client.Get(value)",
            "client:=NewStore();client.Get(value)",
        ),
        (
            "XSS",
            79,
            'w.Header().Set("Content-Type","text/html"); w.Write([]byte(value))',
            'w.Header().Set("Content-Type","text/plain"); w.Write([]byte(value))',
        ),
        (
            "XSS",
            79,
            'w.Header().Set("Content-Type","text/html; charset=utf-8"); fmt.Fprintf(w,"%s",value)',
            'w.Header().Set("Content-Type","text/html"); fmt.Fprintf(w,"%s",html.EscapeString(value))',
        ),
    ],
)
def test_sink_specificity_and_digests(rule, cwe, unsafe, safe):
    r = inspect(unsafe)
    assert len(r.findings) == len(r.flows) == 1
    f = r.findings[0]
    assert f.id == "RA-WEB-GO-" + rule and f.weaknesses == [f"CWE-{cwe}"]
    assert f.verification == "STATIC_PATH_VERIFIED" and not f.verified
    assert [*f.supporting_evidence, f.evidence] == r.flows[0].path
    assert f.classification_basis and f.analysis_limit
    for row in r.flows[0].path:
        line = fixture(unsafe).splitlines()[row.line - 1]
        assert row.file == "app.go" and row.column >= 1
        assert row.digest == hashlib.sha256(line.encode()).hexdigest()
    negative = inspect(safe)
    assert not negative.findings and not negative.flows


@pytest.mark.parametrize(
    "body",
    [
        'value = "public";os.Open(value)',
        'if ok {value = "other"};os.Open(value)',
        "if true {return};os.Open(value)",
        "if ok {return} else {return};os.Open(value)",
        'if ok {value="fixed"} else if other {value="fixed"}; os.Open(value)',
        'cache:=map[string]string{};cache["A"]=value;cache["A"]="";os.Open(cache["A"])',
        "q:=struct{X string}{X:value}; q=struct{X string}{}; os.Open(q.X)",
        'r:=NewRequestObject(); os.Open(r.URL.Query().Get("name"))',
        'w.Header().Set("Content-Type","text/html"); w.Header().Set("Content-Type","text/plain"); w.Write([]byte(value))',
        'x:="os.Open(value)";_ = x // os.Open(value)',
        "os.Open(localUnknown(value))",
        "var db Other;db.Query(value)",
    ],
)
def test_no_stale_or_unproven_path(body):
    assert not inspect(body).findings


@pytest.mark.parametrize(
    "body",
    [
        'if value := "fixed"; ok { os.Open(value) }; os.Open(value)',
        'if ok { value := "fixed"; os.Open(value) }; os.Open(value)',
        'if ok {var value string="fixed";os.Open(value)};os.Open(value)',
        'if ok {value="fixed";return};os.Open(value)',
    ],
)
def test_shadow_and_early_return(body):
    assert len(inspect(body).findings) == 1


@pytest.mark.parametrize(
    "binding,value",
    [
        ("const off=true", "off"),
        ("var flag = true", "flag"),
        ("opts:=struct{Off bool}{Off:true}", "opts.Off"),
    ],
)
def test_indirect_tls_structural_match(binding, value):
    body = (
        binding
        + "; _ = &netweb.Transport{TLSClientConfig:&tls.Config{InsecureSkipVerify:"
        + value
        + "}}"
    )
    result = inspect(body)
    (f,) = result.findings
    assert f.id == "RA-STRUCT-GO-TLS" and f.weaknesses == ["CWE-295"]
    assert f.verification == "STRUCTURAL_MATCH"
    assert not result.flows and not f.verified


@pytest.mark.parametrize(
    "body",
    [
        "off:=false; _=tls.Config{InsecureSkipVerify:off}",
        "off:=true;off=false;_=tls.Config{InsecureSkipVerify:off}",
        "off:=readFlag();_=tls.Config{InsecureSkipVerify:off}",
        "off:=true; if alternate { off=false };_=tls.Config{InsecureSkipVerify:off}",
        "off:=true; _=other.Config{InsecureSkipVerify:off}",
        "_ = tls.Config{InsecureSkipVerify:true}",  # direct literal already handled by RA-TLS
        "off:=true;_=tls.Config{ClientAuth:off}",
    ],
)
def test_no_unconfirmed_tls_configuration(body):
    assert not inspect(body).findings


def test_go_ablations():
    body = "off:=true;_ = tls.Config{InsecureSkipVerify:off}; os.Open(value)"
    assert [f.id for f in inspect(body, enable_rules=False).findings] == [
        "RA-WEB-GO-PATH"
    ]
    assert [f.id for f in inspect(body, enable_flow=False).findings] == [
        "RA-STRUCT-GO-TLS"
    ]
    r = report()
    go_quality.inspect_go(
        "a.go", fixture(body), r, enable_rules=False, enable_flow=False
    )
    go_quality.inspect_go("a.txt", fixture(body), r)
    assert not r.findings and "go_quality" not in r.metadata


def test_partial_database_receiver():
    (f,) = inspect('db.Query("SELECT " +value)').findings
    assert f.verification == "PARTIAL_PATH"


def test_no_literal_retained_and_locations_distinct():
    body = 'secretLabel := "示例"; os.Open(value);os.Open(value)'
    r = inspect(body)
    a, b = r.findings
    assert a.fingerprint != b.fingerprint and a.evidence.column < b.evidence.column
    assert (
        a.evidence.column
        == fixture(body).splitlines()[a.evidence.line - 1].index("os.Open") + 1
    )
    assert a.evidence.digest == b.evidence.digest
    assert (
        "示例" not in r.model_dump_json() and "secretLabel" not in r.model_dump_json()
    )


def test_parse_size_and_match_limits(monkeypatch):
    r = report()
    go_quality.inspect_go("after.go", "package p\nfunc bad( {\n", r)
    go_quality.inspect_go("huge.go", " " * (go_quality.MAX_BYTES + 1), r)
    monkeypatch.setattr(go_quality, "MAX_FINDINGS", 1)
    go_quality.inspect_go("app.go", fixture("os.Open(value);os.Open(value)"), r)
    assert len(r.findings) == len(r.flows) == 1
    meta = r.metadata["go_quality"]
    assert meta["failed"] == 1 and meta["skipped"] == 2
    assert meta["reasons"] == {"PARSE_ERROR": 1, "FILE_SIZE": 1, "FINDING_LIMIT": 1}


def test_request_constructor_is_not_transport():
    prefix = 'req,_:=netweb.NewRequest("GET",value,nil);'
    r = inspect(prefix + "netweb.DefaultClient.Do(req)")
    (f,) = r.findings
    assert (
        f.weaknesses == ["CWE-918"]
        and f.evidence.line == f.supporting_evidence[-1].line
    )
    assert any(
        e.indicator == "Outbound URL supplied to request" for e in f.supporting_evidence
    )
    assert not inspect(prefix + "_ = req").findings
    assert not inspect(prefix + "req.URL=other;netweb.DefaultClient.Do(req)").findings
    assert not inspect(
        'req,_:=netweb.NewRequest("POST","https://example.invalid",strings.NewReader(value)); netweb.DefaultClient.Do(req)'
    ).findings


def test_dynamic_request_fields_and_unresolved_pointer_writes():
    assert inspect('os.Open(r.Form["key"][0])').findings
    assert not inspect("modify(&value);os.Open(value)").findings
    assert not inspect("cmd:=exec.Command(value);modify(&cmd);cmd.Run()").findings
    assert not inspect(
        "off:=true;modify(&off);_=tls.Config{InsecureSkipVerify:off}"
    ).findings


def test_same_line_origins_in_local_callee():
    result = report()
    src = (
        fixture('use(r.FormValue("x")); use(r.FormValue("y"))')
        + "func use(p string){os.Open(p)}\n"
    )
    go_quality.inspect_go("file.go", src, result)
    assert len(result.findings) == 2
    a, b = result.findings
    assert a.evidence == b.evidence
    assert a.fingerprint != b.fingerprint


def test_unsupported_input_never_uses_broad_http_source():
    assert not inspect('var fake Thing; os.Open(fake.FormValue("x"))').findings
    assert not inspect(
        'other.Get(value); _=netweb.Get("https://example.invalid")'
    ).findings


def test_budget_gap_details_bounded(monkeypatch):
    monkeypatch.setattr(go_quality, "MAX_TOTAL", 1)
    r = report()
    src = fixture("os.Open(value)")
    for i in range(110):
        go_quality.inspect_go(f"{i}.go", src, r)
    assert len(r.findings) == 1
    assert r.metadata["go_quality"]["reasons"] == {"TOTAL_LIMIT": 109}
    assert len(r.metadata["go_quality"]["gaps"]) == 100


def test_invalid_loop_state_is_not_reused():
    assert not inspect('for ready { value="fixed" };os.Open(value)').findings


@pytest.mark.parametrize(
    "body",
    [
        'm:=map[string]string{"x":value};delete(m,"x");os.Open(m["x"])',
        'm:=map[string]string{"x":value};clear(m);os.Open(m["x"])',
        'm:=map[string]string{"x":value};p:=m;delete(p,"x");os.Open(m["x"])',
        'm:=make(map[string]string);m["x"]=value;clear(m);os.Open(m["x"])',
        'm:=map[string]string{"x":value};delete(m,k);os.Open(m["x"])',
        "var b bytes.Buffer;b.WriteString(value);b.Truncate(0);conn.Query(b.String())",
        'q:=struct{Term string}{Term:value};q.Term="fixed";p:=q;conn.Query(p.Term)',
        'q:=&struct{Term string}{Term:value};p:=q;p.Term="fixed";conn.Query(q.Term)',
        'req,_:=netweb.NewRequest("GET",value,nil);req.URL.Host="example.invalid";netweb.DefaultClient.Do(req)',
        'req,_:=netweb.NewRequest("GET",value,nil);alias:=req;alias.URL=localURL;netweb.DefaultClient.Do(req)',
        'cmd:=exec.Command(value);other:=cmd;other.Path="fixed";cmd.Run()',
        'cmd:=exec.Command("sh","-c",value);other:=cmd;other.Args[2]="fixed";cmd.Run()',
        'w.Header().Set("Content-Type","text/html");w.Header().Del("Content-Type");w.Write([]byte(value))',
        'other:=w;w.Header().Set("Content-Type","text/html");other.Header().Del("Content-Type");w.Write([]byte(value))',
    ],
)
def test_mutation_invalidates_original_evidence(body):
    r = inspect(body)
    assert not r.findings and not r.flows


@pytest.mark.parametrize(
    "body",
    [
        'm:=map[string]string{"x":value};delete(m,"y");os.Open(m["x"])',
        'm:=make(map[string]string);p:=m;p["x"]=value;os.Open(m["x"])',
        'm:=map[string]string{"x":value};p:=map[string]string{"x":value};clear(p);os.Open(m["x"])',
        "var b bytes.Buffer;b.Truncate(0);b.WriteString(value);conn.Query(b.String())",
        'q:=struct{Term string}{Term:value};p:=q;q.Term="fixed";conn.Query(p.Term)',
        "q:=struct{Term string}{};q.Term=value;p:=q;conn.Query(p.Term)",
        'req,_:=netweb.NewRequest("GET",value,nil);req.URL.Path="/";netweb.DefaultClient.Do(req)',
        'cmd:=exec.Command(value);other:=cmd;other.Dir="fixed";cmd.Run()',
        'w.Header().Set("Content-Type","text/html");w.Header().Del("Content-Length");w.Write([]byte(value))',
    ],
)
def test_unrelated_mutations_preserve_evidence(body):
    r = inspect(body)
    assert len(r.findings) == len(r.flows) == 1


@pytest.mark.parametrize("flow", [True, False])
def test_tls_mutation_and_callback_uncertainty(flow):
    assert not inspect(
        "flag:=true;modify(&flag);_=tls.Config{InsecureSkipVerify:flag}",
        enable_flow=flow,
    ).findings
    assert not inspect(
        "a:=struct{Flag bool}{Flag:true};modify(&a.Flag);_=tls.Config{InsecureSkipVerify:a.Flag}",
        enable_flow=flow,
    ).findings
    assert not inspect(
        "a:=struct{Flag bool}{Flag:true};a.Flag=false;b:=a;_=tls.Config{InsecureSkipVerify:b.Flag}",
        enable_flow=flow,
    ).findings
    assert not inspect(
        'm:=map[string]bool{"x":true};delete(m,"x");_=tls.Config{InsecureSkipVerify:m["x"]}',
        enable_flow=flow,
    ).findings
    (hit,) = inspect(
        "flag:=true;_=tls.Config{InsecureSkipVerify:flag,VerifyConnection:checkPeer}",
        enable_flow=flow,
    ).findings
    assert hit.verification == "STRUCTURAL_MATCH"
    assert "UNKNOWN" in hit.analysis_limit
