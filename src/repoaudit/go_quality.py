"""Bounded Go request flows. Parse inert bytes, never resolve modules on disk."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any

from tree_sitter import Node

from .boundary_rules import field, nodes
from .language_ir import parser
from .models import Category, Evidence, Finding, Flow, Report

RULE_VERSION = "go-request-2"
MAX_BYTES = 256 * 1024
MAX_VISITS = 50_000
MAX_FINDINGS = 64
MAX_TOTAL = 4096
MAX_DEPTH = 48
MAX_MEMBERS = 128

# Each sink receives only the argument that can affect its security property.
RULES: dict[str, tuple[int, Category, str, str]] = {
    "PATH": (
        22,
        "Access Control",
        "Request data determines a filesystem path",
        "Resolve under a trusted root and enforce confinement at open time.",
    ),
    "COMMAND": (
        78,
        "Scanner Finding",
        "Request data selects a program or shell command",
        "Use a fixed executable and validated arguments without shell interpretation.",
    ),
    "SQL": (
        89,
        "Scanner Finding",
        "Request data becomes query text",
        "Bind query parameters separately and restrict identifiers to a fixed set.",
    ),
    "SSRF": (
        918,
        "Scanner Finding",
        "Request data selects an outbound destination",
        "Restrict allowed destinations and validate resolved addresses and redirects.",
    ),
    "XSS": (
        79,
        "Scanner Finding",
        "Request data reaches an HTML response",
        "Use context-aware HTML escaping and avoid treating input as trusted markup.",
    ),
    "TLS": (
        295,
        "Cryptography",
        "TLS peer verification disabled via a local boolean",
        "Use normal certificate and hostname verification. Verify any custom trust logic separately.",
    ),
}
PATH_CALLS = {
    "os.Open",
    "os.OpenFile",
    "os.ReadFile",
    "os.WriteFile",
    "os.Create",
    "os.ReadDir",
    "os.Mkdir",
    "os.MkdirAll",
    "os.Remove",
    "os.RemoveAll",
    "os.Stat",
    "os.Rename",
    "os.Symlink",
    "io/ioutil.ReadFile",
    "io/ioutil.WriteFile",
}
REQUEST_TYPES = {
    "net/http.Request": "request",
    "net/http.Client": "client",
    "net/http.ResponseWriter": "writer",
    "github.com/gin-gonic/gin.Context": "framework",
    "github.com/labstack/echo/v4.Context": "framework",
    "github.com/gofiber/fiber/v2.Ctx": "framework",
    "database/sql.DB": "database",
    "database/sql.Tx": "database",
    "database/sql.Conn": "database",
}
DB_CALLS = {
    "Query",
    "Exec",
    "QueryRow",
    "Prepare",
    "QueryContext",
    "QueryRowContext",
    "ExecContext",
    "PrepareContext",
    "NamedExec",
    "Raw",
    "Joins",
}
STRING_TYPES = {"interpreted_string_literal", "raw_string_literal"}


class Limit(Exception):
    pass


def spelling(node: Node | None) -> str:
    if node is None or node.end_byte - node.start_byte > 512:
        return ""
    return (node.text or b"").decode("utf-8", "replace")


def children(node: Node | None) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"] if node else []


@dataclass(frozen=True, slots=True)
class Value:
    kind: str = ""
    trace: tuple[Evidence, ...] = ()
    literal: str = ""
    destination: bool = False
    constructor: Node | None = None
    members: tuple[tuple[str, Value], ...] = ()
    path_guard: bool = False


EMPTY = Value()
State = dict[str, Value]


class Inspector:
    def __init__(
        self,
        name: str,
        source: str,
        report: Report,
        stats: dict[str, Any],
        *,
        enable_flow: bool,
        enable_rules: bool,
    ):
        self.name = name
        self.flow = enable_flow
        self.rules = enable_rules
        self.report = report
        self.stats = stats
        self.lines = source.split("\n")
        self.seen: set[tuple[str, int, int, int | None]] = set()
        self.imports: dict[str, str] = {}
        self.functions: dict[str, Node] = {}
        self.stack: list[str] = []
        self.remaining = MAX_VISITS
        self.evidence_bytes = 4 * 1024 * 1024

    def inspect(self, program: Node) -> None:
        functions = []
        for node in children(program):
            if node.type == "import_declaration":
                for item in nodes(node):
                    if item.type != "import_spec":
                        continue
                    path = spelling(field(item, "path")).strip('"\x60')
                    alias = (
                        spelling(field(item, "name"))
                        or re.sub(r"/v\d+$", "", path).rsplit("/", 1)[-1]
                    )
                    if alias and alias not in {"_", "."}:
                        self.imports[alias] = path
            if node.type in {"function_declaration", "method_declaration"}:
                functions.append(node)
                if node.type == "function_declaration":
                    self.functions[spelling(field(node, "name"))] = node
        for fn in functions:
            self.function(fn, None)

    def tick(self, depth: int) -> None:
        self.remaining -= 1
        if self.remaining < 0 or depth > MAX_DEPTH:
            raise Limit("AST_BUDGET")

    def evidence(self, n: Node, op: str) -> Evidence:
        row, offset = n.start_point
        line = self.lines[row].rstrip("\r").encode()
        self.evidence_bytes -= len(line)
        if self.evidence_bytes < 0:
            raise Limit("EVIDENCE_BUDGET")
        return Evidence(
            file=self.name,
            line=row + 1,
            column=len(line[:offset].decode()) + 1,
            digest=hashlib.sha256(line).hexdigest(),
            indicator=op,
        )

    def via(self, v: Value, n: Node, op: str) -> Value:
        if not v.trace:
            return v
        if len(v.trace) >= 24:
            raise Limit("TRACE_LIMIT")
        return replace(v, trace=(*v.trace, self.evidence(n, op)))

    def source(self, n: Node) -> Value:
        return Value(
            "input", (self.evidence(n, "HTTP request value"),), destination=True
        )

    def emit(self, rule: str, n: Node, v: Value, partial: bool = False) -> None:
        if (
            not v.trace
            or (v.kind != "input" and rule != "TLS")
            or (rule == "PATH" and v.path_guard)
        ):
            return
        key = (rule, n.start_byte, v.trace[0].line, v.trace[0].column)
        if key in self.seen:
            return
        if len(self.seen) >= MAX_FINDINGS or self.stats["findings"] >= MAX_TOTAL:
            raise Limit("FINDING_LIMIT")
        self.seen.add(key)
        cwe, category, title, fix = RULES[rule]
        end = self.evidence(n, title)
        verification = "STRUCTURAL_MATCH"
        prefix = "RA-STRUCT-GO-"
        limit = "Only a local configuration assignment was observed. Runtime use and certificate checks in custom callbacks remain UNKNOWN."
        if rule != "TLS":
            prefix = "RA-WEB-GO-"
            limit = "Bounded Go value propagation. Guards, runtime types, reachability and exploitability require review."
            flow = Flow(
                source=v.trace[0],
                supporting_evidence=list(v.trace[1:]),
                sink=end,
                status="inferred" if partial else "verified",
                data_type="HTTP request input",
                destination=title,
                confidence="MEDIUM",
            )
            self.report.flows.append(flow)
            verification = flow.verification
        self.report.findings.append(
            Finding(
                id=prefix + rule,
                category=category,
                title=title,
                evidence=end,
                supporting_evidence=list(v.trace),
                severity="MEDIUM",
                confidence="MEDIUM",
                weaknesses=[f"CWE-{cwe}"],
                classification_basis=title,
                verification=verification,
                analysis_limit=limit,
                recommendation=fix,
            )
        )
        self.stats["findings"] += 1

    def qualified(self, raw: str, env: State) -> str:
        name, dot, member = raw.lstrip("*").partition(".")
        if not dot or name in env or name not in self.imports:
            return ""
        return self.imports[name] + "." + member

    def function(self, fn: Node, actuals: list[Value] | None) -> Value:
        name = spelling(field(fn, "name"))
        if name in self.stack:
            return EMPTY
        if len(self.stack) >= 5:
            raise Limit("CALL_DEPTH")
        self.stack.append(name)
        env: State = {}
        for receiver in children(field(fn, "receiver")):
            for ident in receiver.children_by_field_name("name"):
                env[spelling(ident)] = EMPTY
        i = 0
        for param in children(field(fn, "parameters")):
            qualified = (
                self.qualified(spelling(field(param, "type")), env) if self.flow else ""
            )
            for ident in param.children_by_field_name("name"):
                if actuals is None:
                    value = Value(REQUEST_TYPES.get(qualified, ""))
                else:
                    value = actuals[i] if i < len(actuals) else EMPTY
                env[spelling(ident)] = value
                i += 1
        result = self.block(field(fn, "body"), env, 0)
        self.stack.pop()
        return result or EMPTY

    def block(self, node: Node | None, env: State, depth: int) -> Value | None:
        self.tick(depth)
        for n in children(node):
            self.tick(depth)
            kind = n.type
            if kind in {"statement_list", "var_declaration", "const_declaration"}:
                ret = self.block(n, env, depth + 1)
                if ret is not None:
                    return ret
            elif kind in {
                "short_var_declaration",
                "assignment_statement",
                "const_spec",
                "var_spec",
            }:
                self.assign(n, env, depth)
            elif kind == "return_statement":
                vals = [
                    self.expr(e, env, depth + 1)
                    for e in children(next(iter(children(n)), None))
                ]
                return (
                    self.via(vals[0], n, "Local function return")
                    if len(vals) == 1
                    else EMPTY
                )
            elif kind == "if_statement":
                result = self.branch(n, env, depth + 1)
                if result is not None:
                    return result
            elif kind in {"expression_statement", "defer_statement", "go_statement"}:
                for child in children(n):
                    self.expr(child, env, depth + 1)
            elif kind not in {"empty_statement", "type_declaration"}:
                # Do not carry old bindings across unmodelled control flow.
                for k in env:
                    env[k] = EMPTY
            if len(env) > 384:
                raise Limit("BINDING_LIMIT")
        return None

    def branch(self, n: Node, env: State, depth: int) -> Value | None:
        """Keep only bindings shared by all fallthrough paths, respecting block scope."""
        self.tick(depth)
        outer = env.copy()
        init = field(n, "initializer")
        hidden: set[str] = set()
        if init is not None:
            if init.type == "short_var_declaration":
                hidden = {spelling(k) for k in children(field(init, "left"))}
            self.assign(init, env, depth)
        condition = field(n, "condition")
        self.expr(condition, env, depth + 1)
        paths: list[State] = []
        for truth, arm in ((True, "consequence"), (False, "alternative")):
            if (
                condition
                and condition.type in {"true", "false"}
                and truth != (condition.type == "true")
            ):
                continue
            branch = field(n, arm)
            scope = env.copy()
            if branch and branch.type == "if_statement":
                result = self.branch(branch, scope, depth + 1)
            else:
                result = self.block(branch, scope, depth + 1)
            if result is not None:
                continue
            # Block-local declarations do not update the enclosing scope.
            for group in children(branch):
                if group.type != "statement_list":
                    continue
                for stmt in children(group):
                    if stmt.type == "short_var_declaration":
                        hidden_in_arm = children(field(stmt, "left"))
                    elif stmt.type in {"var_declaration", "const_declaration"}:
                        hidden_in_arm = [
                            k
                            for spec in children(stmt)
                            for k in spec.children_by_field_name("name")
                        ]
                    else:
                        continue
                    for ident in hidden_in_arm:
                        name = spelling(ident)
                        scope[name] = env.get(name, EMPTY)
            if not truth and not paths and self.flow and condition is not None:
                self.guards(condition, scope)
            paths.append(scope)
        if not paths:
            return EMPTY
        for key in list(env):
            if key in hidden:
                if key in outer:
                    env[key] = outer[key]
                else:
                    del env[key]
            else:
                candidate = paths[0].get(key, EMPTY)
                env[key] = (
                    candidate if candidate == paths[-1].get(key, EMPTY) else EMPTY
                )
        return None

    def guards(self, condition: Node, env: State) -> None:
        # Conservative abstention on validation branches. This does not
        # constitute proof that the guard fully confines the input.
        checked: set[tuple[int, int | None]] = set()
        for item in nodes(condition):
            self.tick(0)
            if item.type == "identifier":
                val = env.get(spelling(item), EMPTY)
                if val.kind in {"url_target", "ip_target", "signed"} and val.trace:
                    checked.add((val.trace[0].line, val.trace[0].column))
            if item.type == "index_expression":
                key = spelling(field(item, "index"))
                if key in env and env[key].kind == "input":
                    env[key] = EMPTY
            if item.type != "call_expression":
                continue
            fn = spelling(field(item, "function"))
            target = self.qualified(fn, env)
            args = children(field(item, "arguments"))
            if (
                target
                in {
                    "strings.HasPrefix",
                    "path/filepath.IsLocal",
                    "regexp.MatchString",
                }
                or fn.endswith(".MatchString")
                or (
                    target == "strings.Contains"
                    and len(args) == 2
                    and spelling(args[1])[1:-1] == ".."
                )
            ):
                for a in args:
                    key = spelling(a)
                    if key in env and env[key].kind == "input":
                        env[key] = (
                            replace(env[key], path_guard=True)
                            if target
                            in {
                                "strings.HasPrefix",
                                "path/filepath.IsLocal",
                                "strings.Contains",
                            }
                            else EMPTY
                        )
        for key, val in env.items():
            if (
                val.kind == "input"
                and val.trace
                and (val.trace[0].line, val.trace[0].column) in checked
            ):
                env[key] = replace(val, destination=False)

    @staticmethod
    def replace_aliases(env: State, old: Value, new: Value) -> None:
        # Reference copies share an immutable snapshot. Equality alone would
        # also invalidate unrelated objects with identical data.
        for key, current in env.items():
            if current is old:
                env[key] = new

    def member_write(self, env: State, root: str, sub: str, value: Value) -> None:
        obj = env[root]
        fields = dict(obj.members)
        if not sub:
            fields.clear()
        elif value.kind in {"true", "input"}:
            fields[sub] = value
        else:
            fields.pop(sub, None)
        if len(fields) > MAX_MEMBERS:
            raise Limit("MEMBER_LIMIT")
        updated = replace(obj, members=tuple(fields.items()))
        if obj.kind == "shared":
            self.replace_aliases(env, obj, updated)
        else:
            env[root] = updated

    def assign(self, n: Node, env: State, depth: int) -> None:
        if n.type == "expression_statement":
            for child in children(n):
                self.expr(child, env, depth + 1)
            return
        lhs = children(field(n, "left")) or list(n.children_by_field_name("name"))
        rhs = children(field(n, "right") or field(n, "value"))
        vals = [self.expr(item, env, depth + 1) for item in rhs]
        for i, key in enumerate(lhs):
            name = spelling(key)
            if not name or name == "_":
                continue
            value = vals[i] if i < len(vals) else EMPTY
            if not rhs:
                declared = self.qualified(spelling(field(n, "type")), env)
                if declared in {"bytes.Buffer", "strings.Builder"}:
                    value = Value("builder")
                elif self.flow and REQUEST_TYPES.get(declared) in {
                    "database",
                    "client",
                }:
                    value = Value(REQUEST_TYPES[declared])
            if key.type == "identifier":
                for old in list(env):
                    if old.startswith((name + ".", name + "[")):
                        del env[old]
            if self.rules and value.kind == "true" and not value.trace:
                value = Value("true", (self.evidence(key, "Boolean bound to true"),))
            if key.type in {"index_expression", "selector_expression"}:
                obj = spelling(field(key, "operand"))
                base = env.get(obj, EMPTY)
                idx = field(key, "index")
                if base.kind in {"composite", "shared"}:
                    sub = name[len(obj) :]
                    if idx and idx.type not in STRING_TYPES | {"int_literal"}:
                        sub = ""
                    self.member_write(
                        env, obj, sub, self.via(value, key, "Field write")
                    )
                    continue
                if idx and idx.type not in STRING_TYPES | {"int_literal"}:
                    for item in list(env):
                        if item.startswith(obj + "["):
                            del env[item]
                    continue
                # A changed authority, whole URL, or command selector breaks
                # the earlier source-to-constructor proof, including aliases.
                head = name.partition(".")[0]
                ref = env.get(head, EMPTY)
                if (
                    ref.kind == "http_request"
                    and name[len(head) :] in {".URL", ".URL.Host", ".URL.Opaque"}
                ) or (
                    ref.kind == "pending"
                    and (
                        name[len(head) :] in {".Path", ".Args"} or obj == head + ".Args"
                    )
                ):
                    self.replace_aliases(env, ref, EMPTY)
            if value.members and value.kind == "composite":
                value = replace(
                    value,
                    members=tuple(
                        (sub, self.via(member, key, "Composite value binding"))
                        for sub, member in value.members
                    ),
                )
            env[name] = (
                self.via(value, key, "Local binding")
                if value.kind == "input"
                else value
            )

    def invalidate_addresses(self, args: list[Node], env: State) -> None:
        # Structural and flow checks need the same write barrier when a
        # possible output parameter escapes into an unmodelled call.
        for item in args:
            if (
                item.type != "unary_expression"
                or spelling(field(item, "operator")) != "&"
            ):
                continue
            target = field(item, "operand")
            if not target:
                continue
            root = spelling(field(target, "operand"))
            ref = spelling(target)
            if root and env.get(root, EMPTY).kind in {"shared", "composite"}:
                self.member_write(env, root, ref[len(root) :], EMPTY)
            elif ref in env:
                env[ref] = EMPTY
                for child_name in list(env):
                    if child_name.startswith((ref + ".", ref + "[")):
                        del env[child_name]

    def expr(self, n: Node | None, env: State, depth: int) -> Value:
        self.tick(depth)
        if n is None:
            return EMPTY
        k = n.type
        if k in STRING_TYPES:
            return Value("literal", literal=spelling(n)[1:-1])
        if self.rules and k == "true":
            return Value("true")
        if k == "identifier":
            return env.get(spelling(n), EMPTY)
        if k == "call_expression":
            if not self.flow and spelling(field(n, "function")) not in {
                "delete",
                "clear",
                "make",
            }:
                args = children(field(n, "arguments"))
                for arg in args:
                    self.expr(arg, env, depth + 1)
                self.invalidate_addresses(args, env)
                return EMPTY
            return self.call(n, env, depth)
        if k in {"selector_expression", "index_expression"}:
            if spelling(n) in env:
                return env[spelling(n)]
            base = self.expr(field(n, "operand"), env, depth + 1)
            attr = spelling(field(n, "field"))
            if base.kind in {"composite", "shared"}:
                sub = spelling(n)[len(spelling(field(n, "operand"))) :]
                return dict(base.members).get(sub, EMPTY)
            if base.kind == "request":
                if attr in {"Header", "Form", "PostForm"}:
                    return Value("params")
                if attr == "URL":
                    return Value("url")
                if attr in {"Body", "RequestURI", "Host"}:
                    return self.source(n)
            if base.kind == "url" and attr in {"Path", "RawQuery", "RawPath"}:
                return self.source(n)
            if base.kind == "cookie" and attr == "Value":
                return self.source(n)
            if base.kind == "decoded" and k == "selector_expression":
                return replace(base, kind="input")
            if base.kind == "params" and k == "index_expression":
                return self.source(n)
            if (
                base.kind == "input"
                and k == "index_expression"
                and spelling(field(n, "index")).isdigit()
            ):
                return base
            return EMPTY
        if k in {
            "parenthesized_expression",
            "literal_element",
            "type_conversion_expression",
            "slice_expression",
        }:
            return self.expr(
                children(n)[-1] if k != "slice_expression" else field(n, "operand"),
                env,
                depth + 1,
            )
        if k == "binary_expression":
            a = self.expr(field(n, "left"), env, depth + 1)
            b = self.expr(field(n, "right"), env, depth + 1)
            if spelling(field(n, "operator")) == "+":
                if a.kind == "input":
                    return a
                if b.kind == "input":
                    return replace(
                        b,
                        destination=b.destination
                        and a.kind == "literal"
                        and a.literal in {"http://", "https://", "//"},
                    )
        elif k == "composite_literal":
            tls = (
                self.rules
                and self.qualified(spelling(field(n, "type")), env)
                == "crypto/tls.Config"
            )
            members = []
            for i, elem in enumerate(children(field(n, "body"))):
                v = self.expr(field(elem, "value") or elem, env, depth + 1)
                key = spelling(field(elem, "key"))
                if not tls and v.kind in {"input", "true"}:
                    if v.kind == "true" and not v.trace:
                        v = Value(
                            "true", (self.evidence(elem, "Boolean field set to true"),)
                        )
                    sub = (
                        "." + key if key.isidentifier() else "[" + (key or str(i)) + "]"
                    )
                    members.append((sub, v))
                    if len(members) > MAX_MEMBERS:
                        raise Limit("MEMBER_LIMIT")
                if (
                    tls
                    and spelling(field(elem, "key")) == "InsecureSkipVerify"
                    and v.kind == "true"
                    and v.trace
                ):
                    self.emit("TLS", elem, v)
            literal_type = field(n, "type")
            if literal_type and literal_type.type in {"map_type", "slice_type"}:
                return Value("shared", members=tuple(members))
            if members or literal_type and literal_type.type == "struct_type":
                return Value("composite", members=tuple(members))
            if self.qualified(spelling(field(n, "type")), env) == "net/http.Client":
                return Value("client")
        elif k == "unary_expression":
            inner = self.expr(field(n, "operand"), env, depth + 1)
            if spelling(field(n, "operator")) == "&" and inner.kind in {
                "client",
                "composite",
            }:
                return (
                    replace(inner, kind="shared")
                    if inner.kind == "composite"
                    else inner
                )
        return EMPTY

    def call(self, n: Node, env: State, depth: int) -> Value:
        fn = field(n, "function")
        raw = spelling(fn)
        full = self.qualified(raw, env)
        receiver = field(fn, "operand") if fn else None
        base = self.expr(receiver, env, depth + 1)
        method = spelling(field(fn, "field")) if fn else ""
        key = spelling(receiver)
        args = children(field(n, "arguments"))
        values = [self.expr(a, env, depth + 1) for a in args]

        def arg(i: int = 0) -> Value:
            return values[i] if i < len(values) else EMPTY

        def first(i: int = 0) -> Value:
            return next((v for v in values[i:] if v.kind == "input"), EMPTY)

        if (
            raw == "make"
            and raw not in env
            and raw not in self.functions
            and args
            and args[0].type in {"map_type", "slice_type"}
        ):
            return Value("shared")
        if (
            raw in {"delete", "clear"}
            and raw not in env
            and raw not in self.functions
            and args
        ):
            root = spelling(args[0])
            sub = ""
            if (
                raw == "delete"
                and len(args) == 2
                and args[1].type in STRING_TYPES | {"int_literal"}
            ):
                sub = "[" + spelling(args[1]) + "]"
            if env.get(root, EMPTY).kind in {"shared", "composite"}:
                self.member_write(env, root, sub, EMPTY)
            elif root and sub:
                env.pop(root + sub, None)
            elif root:
                for binding in list(env):
                    if binding.startswith(root + "["):
                        del env[binding]
            return EMPTY
        if not self.flow:
            return EMPTY

        if base.kind == "request":
            if method in {"FormValue", "PostFormValue", "PathValue"}:
                return self.source(n)
            if method == "Cookie":
                return Value("cookie")
        if base.kind == "framework" and method in {
            "Query",
            "QueryParam",
            "Param",
            "Params",
            "PostForm",
            "FormValue",
            "Body",
        }:
            return self.source(n)
        if full == "github.com/go-chi/chi/v5.URLParam" and arg().kind == "request":
            return self.source(n)
        if full == "github.com/gorilla/mux.Vars" and arg().kind == "request":
            return Value("params")
        if base.kind == "url" and method == "Query":
            return Value("params")
        if base.kind == "params" and method == "Get":
            return self.source(n)
        if full in {"io.ReadAll", "io/ioutil.ReadAll"} and arg().kind == "input":
            return self.via(arg(), n, "Read request body")
        if full == "encoding/json.NewDecoder" and arg().kind == "input":
            return replace(arg(), kind="decoder")
        if base.kind == "decoder" and method == "Decode" and args:
            dest = spelling(args[0])
            if dest.startswith("&") and dest[1:] in env:
                env[dest[1:]] = replace(
                    self.via(base, n, "JSON decode"), kind="decoded"
                )
        else:
            self.invalidate_addresses(args, env)

        if raw in self.functions and raw not in env and first().trace:
            actuals = [self.via(v, n, "Local function argument") for v in values]
            return self.function(self.functions[raw], actuals)
        if raw in {"string", "[]byte"} and raw not in env:
            return arg()
        if full == "net/url.Parse" and arg().kind == "input":
            return replace(arg(), kind="url_target")
        if base.kind == "url_target" and method == "Hostname":
            return base
        if full == "net.ParseIP" and arg().kind == "url_target":
            return replace(arg(), kind="ip_target")
        if full == "crypto/hmac.New":
            return Value("mac")
        if base.kind == "mac" and method == "Write" and arg().kind == "input":
            env[key] = replace(arg(), kind="mac")
        if base.kind == "mac" and method == "Sum":
            return replace(base, kind="signed")
        if method in {"EncodeToString", "Encode"} and arg().kind == "signed":
            return arg()
        if full == "os/exec.LookPath" and arg().kind == "input":
            return self.via(arg(), n, "Executable lookup")
        if full in {
            "path.Join",
            "path/filepath.Join",
            "path.Clean",
            "path/filepath.Clean",
            "path/filepath.Abs",
            "fmt.Sprintf",
            "fmt.Sprint",
            "strings.TrimSpace",
            "strings.ToLower",
            "strings.ToUpper",
        }:
            value = first()
            return self.via(
                replace(value, destination=False), n, "String or path construction"
            )
        if base.kind in {"builder", "buffer"}:
            if method == "WriteString" and arg().kind == "input":
                env[key] = replace(
                    self.via(arg(), n, "Builder append"),
                    kind="buffer",
                    destination=False,
                )
            if method in {"Reset", "Truncate"}:
                env[key] = Value("builder")
            if method == "String" and base.kind == "buffer":
                return replace(base, kind="input")
        if full in PATH_CALLS:
            self.emit(
                "PATH", n, first() if full in {"os.Symlink", "os.Rename"} else arg()
            )
        if full == "net/http.ServeFile":
            self.emit("PATH", n, arg(2))
        if full in {"os/exec.Command", "os/exec.CommandContext"}:
            idx = int(full.endswith("Context"))
            program = arg(idx)
            selected = program
            if (
                program.kind == "literal"
                and program.literal.rsplit("/", 1)[-1]
                in {
                    "sh",
                    "bash",
                    "dash",
                    "ksh",
                    "zsh",
                }
                and arg(idx + 1).literal in {"-c", "-lc", "-ec"}
            ):
                selected = arg(idx + 2)
            if selected.kind == "input":
                return replace(selected, kind="pending", constructor=n)
        if (
            base.kind == "pending"
            and base.constructor
            and method in {"Run", "Start", "CombinedOutput", "Output"}
        ):
            self.emit("COMMAND", base.constructor, replace(base, kind="input"))
        if full in {
            "os.StartProcess",
            "syscall.Exec",
            "syscall.ForkExec",
            "syscall.StartProcess",
        }:
            self.emit("COMMAND", n, arg())
        if method in DB_CALLS and (
            base.kind == "database"
            or (key not in env and key.lower() in {"db", "tx", "database"})
        ):
            self.emit(
                "SQL", n, arg(int(method.endswith("Context"))), base.kind != "database"
            )
        if (
            full
            in {
                "net/http.Get",
                "net/http.Head",
                "net/http.Post",
                "net/http.PostForm",
                "github.com/gorilla/websocket.DefaultDialer.Dial",
            }
            and arg().destination
        ):
            self.emit("SSRF", n, arg())
        if (
            base.kind == "client"
            and method in {"Get", "Head", "Post", "PostForm"}
            and arg().destination
        ):
            self.emit("SSRF", n, arg())
        if full in {"net/http.NewRequest", "net/http.NewRequestWithContext"}:
            url = arg(2 if full.endswith("WithContext") else 1)
            if url.kind == "input" and url.destination:
                return replace(
                    self.via(url, n, "Outbound URL supplied to request"),
                    kind="http_request",
                )
        if (
            (base.kind == "client" and method == "Do")
            or full == "net/http.DefaultClient.Do"
        ) and arg().kind == "http_request":
            self.emit("SSRF", n, replace(arg(), kind="input"))
        if base.kind in {"writer", "html"} and method == "Header":
            return Value("headers", literal=key)
        if (
            base.kind == "headers"
            and method in {"Set", "Del"}
            and arg().literal.lower() == "content-type"
        ):
            current = env.get(base.literal, EMPTY)
            updated = Value(
                "html"
                if method == "Set"
                and arg(1).literal.lower().split(";")[0].strip() == "text/html"
                else "writer"
            )
            if current.kind in {"writer", "html"}:
                self.replace_aliases(env, current, updated)
        if base.kind == "html" and method == "Write":
            self.emit("XSS", n, arg())
        if (
            full in {"fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln", "io.WriteString"}
            and arg().kind == "html"
        ):
            self.emit("XSS", n, first(1))
        return EMPTY


def inspect_go(
    name: str,
    source: str,
    report: Report,
    *,
    enable_flow: bool = True,
    enable_rules: bool = True,
) -> None:
    if not (enable_flow or enable_rules) or PurePosixPath(name).suffix.lower() != ".go":
        return
    stats: Any = report.metadata.setdefault(
        "go_quality",
        {
            "version": RULE_VERSION,
            "analyzed": 0,
            "failed": 0,
            "skipped": 0,
            "findings": 0,
            "reasons": {},
            "gaps": [],
        },
    )
    try:
        if len(source) > MAX_BYTES:
            raise Limit("FILE_SIZE")
        encoded = source.encode()
        if len(encoded) > MAX_BYTES:
            raise Limit("FILE_SIZE")
        if stats["findings"] >= MAX_TOTAL:
            raise Limit("TOTAL_LIMIT")
        root = parser(".go").parse(encoded).root_node
        if root.has_error:
            raise Limit("PARSE_ERROR")
        if root.descendant_count > MAX_VISITS:
            raise Limit("NODE_LIMIT")
        Inspector(
            name,
            source,
            report,
            stats,
            enable_flow=enable_flow,
            enable_rules=enable_rules,
        ).inspect(root)
        stats["analyzed"] += 1
    except (Limit, RecursionError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, Limit) else "PARSER_LIMIT"
        stats["failed" if reason in {"PARSE_ERROR", "PARSER_LIMIT"} else "skipped"] += 1
        tally = stats["reasons"]
        tally[reason] = tally.get(reason, 0) + 1
        if len(stats["gaps"]) < 100:
            stats["gaps"].append({"file": name, "reason": reason})
