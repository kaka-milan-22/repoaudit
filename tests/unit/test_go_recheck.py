"""Inert Go text. No target import, compilation or runtime dependencies."""

import hashlib

import pytest

from repoaudit.evidence_index import link_evidence
from repoaudit.go_quality import inspect_go
from repoaudit.models import Report


def inspect(body: str, extra: str = "", *, flow: bool = True) -> Report:
    text = f"""package demo
import (
    "bytes"
    "database/sql"
    "encoding/base64"
    "encoding/gob"
    "encoding/json"
    "fmt"
    h "html/template"
    "net"
    web "net/http"
    "os"
    "os/exec"
    "runtime"
    dbg "runtime/debug"
    plain "text/template"
)
type Payload struct {{ Item any }}
type Settings struct {{ Password string; APIKey string `json:"-"` }}
{extra}
func check(out web.ResponseWriter, req *web.Request, conn *sql.DB) {{
    incoming := req.FormValue("choice")
    {body}
}}
"""
    report = Report(
        repository="synthetic", commit_sha="x", revision_kind="local", configuration={}
    )
    inspect_go("sample.go", text, report, enable_flow=flow)
    metadata = report.metadata["go_quality"]
    assert isinstance(metadata, dict) and metadata["analyzed"] == 1
    link_evidence(report)
    assert len(report.findings) == len(report.flows)
    for f in report.findings:
        assert len(f.flow_indices) == 1 and not f.verified
        for p in report.flows[f.flow_indices[0]].path:
            line = text.splitlines()[p.line - 1]
            assert p.file == "sample.go" and p.column
            assert hashlib.sha256(line.encode()).hexdigest() == p.digest
    assert "room-tag-fixture" not in report.model_dump_json()
    return report


HTML = 'out.Header().Set("Content-Type","text/html");'
GOB = "var value any; "
QUERY = 'var b bytes.Buffer;t:=plain.Must(plain.New("sample").Parse("{{.Choice}}"));'
CHANNEL = "ch:=make(chan string,2);ch<-incoming;"


@pytest.mark.parametrize(
    "cwe,positive,negative",
    [
        (
            502,
            GOB + "gob.NewDecoder(req.Body).Decode(&value)",
            GOB + "gob.NewDecoder(local).Decode(&value)",
        ),
        (
            502,
            GOB + "gob.NewDecoder(req.Body).Decode(&value)",
            GOB + "json.NewDecoder(req.Body).Decode(&value)",
        ),
        (
            502,
            GOB + "d:=gob.NewDecoder(req.Body);d.Decode(&value)",
            "var value string;gob.NewDecoder(req.Body).Decode(&value)",
        ),
        (
            502,
            GOB + "gob.NewDecoder(req.Body).Decode(&value)",
            GOB + "d:=gob.NewDecoder(req.Body);_=d",
        ),
        (
            502,
            "obj:=&Payload{};gob.NewDecoder(req.Body).Decode(&obj.Item)",
            "obj:=&Settings{};gob.NewDecoder(req.Body).Decode(&obj.Password)",
        ),
        (
            502,
            GOB
            + 'c,_:=req.Cookie("key");b,_:=base64.StdEncoding.DecodeString(c.Value);gob.NewDecoder(bytes.NewReader(b)).Decode(&value)',
            GOB + "gob.NewDecoder(bytes.NewReader(fixed)).Decode(&value)",
        ),
        (200, "out.Write(dbg.Stack())", "local.Write(dbg.Stack())"),
        (
            200,
            "b:=make([]byte,8192);n:=runtime.Stack(b,false);out.Write(b[:n])",
            "b:=make([]byte,8192);runtime.Stack(b,false);b=nil;out.Write(b)",
        ),
        (
            200,
            "var b bytes.Buffer;b.Write(dbg.Stack());fmt.Fprint(out,b.String())",
            "var b bytes.Buffer;b.Write(dbg.Stack());b.Reset();fmt.Fprint(out,b.String())",
        ),
        (
            200,
            "for _,item:=range os.Environ(){fmt.Fprintln(out,item)}",
            "for _,item:=range os.Environ(){fmt.Fprintln(local,item)}",
        ),
        (
            200,
            'err:=conn.QueryRow("SELECT ?",incoming).Scan(&v);web.Error(out, err.Error(), 500)',
            'err:=conn.QueryRow("SELECT ?",incoming).Scan(&v);web.Error(out,"Failed",500)',
        ),
        (
            200,
            '_,err:=net.Dial("tcp",host);fmt.Fprint(out,err)',
            '_,err:=net.Dial("tcp",host);fmt.Fprint(local,err)',
        ),
        (
            200,
            'dsn:="password=room-tag-fixture";sql.Open("database",dsn);fmt.Fprint(out,dsn)',
            'dsn:=":memory:";sql.Open("sqlite",dsn);fmt.Fprint(out,dsn)',
        ),
        (
            200,
            's:=Settings{Password:"room-tag-fixture"};json.NewEncoder(out).Encode(s)',
            's:=Settings{APIKey:"room-tag-fixture"};json.NewEncoder(out).Encode(s)',
        ),
        (
            200,
            's:=Settings{Password:"room-tag-fixture"};json.NewEncoder(out).Encode(s)',
            's:=Settings{Password:"room-tag-fixture"};s.Password="";json.NewEncoder(out).Encode(s)',
        ),
        (
            89,
            "q:=func() string{return incoming};conn.Query(q())",
            'q:=func() string{return incoming};incoming="fixed";conn.Query(q())',
        ),
        (
            89,
            "defer func(){conn.Query(incoming)}()",
            "q:=func(){conn.Query(incoming)};_=q",
        ),
        (
            89,
            QUERY
            + 't.Execute(&b,map[string]string{"Choice":incoming});conn.Query(b.String())',
            QUERY
            + 't.Execute(&b,map[string]string{"Ignored":incoming});conn.Query(b.String())',
        ),
        (
            78,
            QUERY
            + 't.Execute(&b,map[string]string{"Choice":incoming});exec.Command("sh","-c",b.String()).Run()',
            QUERY
            + 't.Execute(&b,map[string]string{"Choice":incoming});exec.Command("echo",b.String()).Run()',
        ),
        (
            78,
            'os.Setenv("PATH",incoming);exec.Command("tool").Run()',
            'os.Setenv("ALT",incoming);exec.Command("tool").Run()',
        ),
        (
            78,
            'os.Setenv("PATH",incoming);exec.Command("tool").Run()',
            'os.Setenv("PATH",incoming);exec.Command("/bin/tool").Run()',
        ),
        (
            78,
            'os.Setenv("PATH",incoming);exec.Command("tool").Run()',
            'os.Setenv("PATH",incoming);os.Unsetenv("PATH");exec.Command("tool").Run()',
        ),
        (
            78,
            CHANNEL + "exec.Command(<-ch).Run()",
            CHANNEL + '<-ch;ch<-"fixed";exec.Command(<-ch).Run()',
        ),
        (
            22,
            CHANNEL + "os.Open(<-ch)",
            CHANNEL
            + 'another:=make(chan string,1);another<-"fixed";os.Open(<-another)',
        ),
        (
            22,
            "go func(){os.Open(incoming)}()",
            'go func(){incoming:="fixed";os.Open(incoming)}()',
        ),
        (
            79,
            HTML
            + 'out.Header().Set("Note",incoming);fmt.Fprint(out,out.Header().Get("Note"))',
            HTML
            + 'out.Header().Set("Note",incoming);out.Header().Del("Note");fmt.Fprint(out,out.Header().Get("Note"))',
        ),
        (
            79,
            HTML + 'if flag {incoming=req.FormValue("alt")};fmt.Fprint(out,incoming)',
            HTML
            + 'if flag {incoming="yes"}else{incoming="no"};fmt.Fprint(out,incoming)',
        ),
        (
            79,
            HTML + 't,_:=plain.New("p").Parse(incoming);t.Execute(out,nil)',
            HTML + 't,_:=plain.New("p").Parse(incoming);_=t',
        ),
        (
            79,
            HTML + 't,_:=plain.New("p").Parse("{{.}}");t.Execute(out,incoming)',
            HTML + 't,_:=h.New("p").Parse("{{.}}");t.Execute(out,incoming)',
        ),
    ],
)
def test_paired_evidence(cwe: int, positive: str, negative: str) -> None:
    (finding,) = inspect(positive).findings
    assert finding.weaknesses == [f"CWE-{cwe}"]
    assert finding.verification in {"STATIC_PATH_VERIFIED", "PARTIAL_PATH"}
    assert not inspect(negative).findings
    assert not inspect(positive, flow=False).findings


@pytest.mark.parametrize(
    "kind,body",
    [
        ("HTML", "<b>{{.Slot}}</b>"),
        ("JS", "<script>{{.Slot}}</script>"),
        ("CSS", "<style>{{.Slot}}</style>"),
        ("URL", '<a href="{{.Slot}}">Next</a>'),
    ],
)
def test_template_requires_conversion_matching_field_and_html_output(
    kind: str, body: str
) -> None:
    extra = 'var page=h.Must(h.New("p").Parse(`' + body + "`))"
    data = "x:=struct{Slot h." + kind + "}{Slot:h." + kind + "(incoming)}\n"
    use = "page.Execute(out,x)"
    (hit,) = inspect(HTML + data + use, extra).findings
    assert hit.weaknesses == ["CWE-79"] and hit.verification == "PARTIAL_PATH"
    render = hit.scanner_evidence[0]["render"]
    assert isinstance(render, dict)
    assert render["line"] == hit.evidence.line + 1
    assert render["digest"] == hashlib.sha256(use.encode()).hexdigest()
    assert not inspect(data + use, extra).findings
    assert not inspect(HTML + data, extra).findings
    assert not inspect(HTML + data + use, extra.replace(".Slot", ".Other")).findings
    assert not inspect(HTML + data + use.replace("out", "local"), extra).findings


def test_local_dynamic_reader_wrapper() -> None:
    extra = (
        "func unpack(r io.Reader){var box interface{};gob.NewDecoder(r).Decode(&box)}"
    )
    assert inspect("unpack(req.Body)", extra).findings
    assert not inspect("unpack(knownReader)", extra).findings


def test_json_serialization_requires_known_field_output() -> None:
    extra = 'func (s *Settings) MarshalJSON() ([]byte,error){return []byte("{}"),nil}'
    assert not inspect(
        's:=&Settings{Password:"room-tag-fixture"};json.NewEncoder(out).Encode(s)',
        extra,
    ).findings
    assert not inspect(
        's:=Settings{Password:"[REDACTED]"};json.NewEncoder(out).Encode(s)'
    ).findings


def test_changed_header_and_scanned_destination_do_not_reuse_bindings() -> None:
    assert not inspect(
        HTML
        + 'alias:=out;out.Header().Set("Note",incoming);alias.Header().Del("Note");fmt.Fprint(out,out.Header().Get("Note"))'
    ).findings
    assert not inspect(
        'conn.QueryRow("SELECT name").Scan(&incoming);os.Open(incoming)'
    ).findings


def test_template_context_and_output_are_independently_required() -> None:
    assert not inspect(
        HTML
        + 't,_:=h.New("p").Parse("<span>{{.}}</span>");t.Execute(out,h.JS(incoming))'
    ).findings
    assert not inspect(
        HTML
        + 't,_:=h.New("p").Parse("{{if false}}{{.}}{{end}}");t.Execute(out,h.HTML(incoming))'
    ).findings
    assert not inspect(
        HTML
        + 't,_:=plain.New("p").Parse("{{.}}");var b bytes.Buffer;t.Execute(&b,incoming);b.Reset();conn.Query(b.String())'
    ).findings


@pytest.mark.parametrize("base", ["os.Getwd()", "os.UserHomeDir()"])
def test_internal_prefix_preserves_path_input(base: str) -> None:
    (hit,) = inspect(f'root,_:={base};os.Open(root+"/"+incoming)').findings
    assert hit.weaknesses == ["CWE-22"]
    assert inspect(
        f'root,_:={base};os.Open(fmt.Sprintf("%s/%s",root,incoming))'
    ).findings
    assert not inspect(f'root,_:={base};os.Open(root+"/fixed")').findings


@pytest.mark.parametrize(
    "pattern", ["%[2]s", "%[2]s %% %s", "%[3]*[2]s", "%[3]*.[3]*[2]s"]
)
def test_explicit_format_indices_only_select_emitted_values(pattern: str) -> None:
    args = f'"{pattern}",dbg.Stack(),"public",4'
    assert not inspect("fmt.Fprintf(out," + args + ")").findings
    assert not inspect("fmt.Fprint(out,fmt.Sprintf(" + args + "))").findings
    assert not inspect("fmt.Fprint(out,fmt.Errorf(" + args + ").Error())").findings
    assert not inspect(
        HTML + "fmt.Fprintf(out," + args.replace("dbg.Stack()", "incoming") + ")"
    ).findings
    assert inspect('fmt.Fprintf(out,"%[2]s %[1]s",dbg.Stack(),"public")').findings


@pytest.mark.parametrize("tag", ["script", "style", "textarea", "title"])
def test_html_trust_is_not_a_script_or_rcdata_context(tag: str) -> None:
    template = f"<{tag}>{{{{.}}}}</{tag}>"
    assert not inspect(
        HTML
        + 't,_:=h.New("p").Parse(`'
        + template
        + "`);t.Execute(out,h.HTML(incoming))"
    ).findings
    assert inspect(
        HTML
        + 't,_:=h.New("p").Parse(`'
        + template
        + "{{.}}`);t.Execute(out,h.HTML(incoming))"
    ).findings


def test_closure_invalidates_captured_assignments_but_not_local_shadows() -> None:
    assert not inspect('func(){incoming="fixed"}();os.Open(incoming)').findings
    assert not inspect(
        'clearValue:=func(){incoming="fixed"};clearValue();os.Open(incoming)'
    ).findings
    assert inspect('func(){incoming:="fixed";_=incoming}();os.Open(incoming)').findings
    assert inspect(
        "func(){var incoming string;_=incoming}();os.Open(incoming)"
    ).findings
