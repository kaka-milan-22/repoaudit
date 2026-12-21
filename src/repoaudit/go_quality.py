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

RULE_VERSION = "go-request-4"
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
    "GOB": (
        502,
        "Scanner Finding",
        "HTTP input reaches Gob decoding into a dynamic interface",
        "Use a bounded schema and explicit destination types. Do not accept untrusted Gob streams.",
    ),
    "DISCLOSURE": (
        200,
        "Privacy",
        "Internal application data reaches an HTTP response",
        "Return only public response fields and opaque error IDs. Keep diagnostic details server-side.",
    ),
    "LEGACY-API": (
        327,
        "Cryptography",
        "Go call selects a legacy encryption API",
        "Check compatibility requirements and migrate new writes to a supported authenticated encryption API.",
    ),
    "TLS": (
        295,
        "Cryptography",
        "TLS peer verification disabled via a local boolean",
        "Use normal certificate and hostname verification. Verify any custom trust logic separately.",
    ),
}
# Go package documentation (see docs/v0.3.1/recheck/legacy-api.md).
# Require the imported package, exact constructor and argument count.
LEGACY_API = {
    "crypto/des.NewCipher": 1,
    "crypto/des.NewTripleDESCipher": 1,
    "crypto/rc4.NewCipher": 1,
    "golang.org/x/crypto/blowfish.NewCipher": 1,
    "golang.org/x/crypto/blowfish.NewSaltedCipher": 2,
    "crypto/cipher.NewCFBEncrypter": 2,
    "crypto/cipher.NewOFB": 2,
    "crypto/rsa.EncryptPKCS1v15": 3,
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
    partial: bool = False


EMPTY = Value()
State = dict[str, Value]


def format_operands(values: list[Value]) -> list[Value]:
    """Track explicit Go fmt indexes. Width and precision consume arguments."""
    if not values or values[0].kind != "literal" or "[" not in values[0].literal:
        return values
    fmt = values[0].literal
    chosen = [values[0]]
    pos = 0
    index = 1
    indexed = False
    while (pos := fmt.find("%", pos)) >= 0:
        pos += 1
        if fmt.startswith("%", pos):
            pos += 1
            continue
        while pos < len(fmt) and fmt[pos] in "+- #0":
            pos += 1
        for precision in (False, True):
            if precision:
                if not fmt.startswith(".", pos):
                    break
                pos += 1
            if fmt.startswith("[", pos):
                match = re.match(r"\[(\d{1,6})\]", fmt[pos:])
                if not match:
                    return values[:1]
                index, indexed = int(match[1]), True
                pos += len(match[0])
            if fmt.startswith("*", pos):
                index += 1
                pos += 1
            else:
                while pos < len(fmt) and fmt[pos].isdigit():
                    pos += 1
        if fmt.startswith("[", pos):
            match = re.match(r"\[(\d{1,6})\]", fmt[pos:])
            if not match:
                return values[:1]
            index, indexed = int(match[1]), True
            pos += len(match[0])
        if pos < len(fmt) and fmt[pos] not in "T%" and 0 < index < len(values):
            chosen.append(values[index])
        pos += 1
        index += 1
    # Unindexed formats can still expose surplus values in EXTRA diagnostics.
    return chosen if indexed else values


def matches_slot(kind: str, before: str) -> bool:
    """Restrict trusted template values to simple compatible contexts."""
    if before.rfind("<!--") > before.rfind("-->"):
        return False
    if kind == "JS":
        return bool(
            re.search(
                r"<script(?:\s[^>]*)?>\s*(?:(?:let|var|const)\s+\w+\s*=\s*)?$", before
            )
        )
    if kind == "CSS":
        return bool(re.search(r"<style(?:\s[^>]*)?>\s*$", before))
    if any(
        before.rfind("<" + tag) > before.rfind("</" + tag)
        for tag in ("script", "style", "textarea", "title", "xmp", "iframe", "noscript")
    ):
        return False
    if kind == "URL":
        return before.rfind("<") > before.rfind(">") and bool(
            re.search(r"""\b(?:href|src|action)\s*=\s*["']$""", before)
        )
    return kind == "HTML" and before.rfind(">") >= before.rfind("<")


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
        self.import_nodes: dict[str, Node] = {}
        self.functions: dict[str, Node] = {}
        self.globals: State = {}
        self.fields: dict[str, set[str]] = {}
        self.public_secrets: dict[str, set[str]] = {}
        self.stack: list[str] = []
        self.remaining = MAX_VISITS
        self.evidence_bytes = 4 * 1024 * 1024

    def inspect(self, program: Node) -> None:
        functions = []
        declarations = []
        custom_encoders: set[str] = set()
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
                        if alias in self.imports:
                            self.import_nodes.pop(alias, None)
                        else:
                            self.import_nodes[alias] = item
                        self.imports[alias] = path
            if node.type in {"function_declaration", "method_declaration"}:
                functions.append(node)
                if node.type == "function_declaration":
                    self.functions[spelling(field(node, "name"))] = node
                elif spelling(field(node, "name")) in {"MarshalJSON", "MarshalText"}:
                    for receiver in children(field(node, "receiver")):
                        custom_encoders.add(
                            spelling(field(receiver, "type")).lstrip("*")
                        )
            if self.flow and node.type == "type_declaration":
                for spec in children(node):
                    name = spelling(field(spec, "name"))
                    body = field(spec, "type")
                    if body and body.type == "struct_type":
                        for item in children(next(iter(children(body)), None)):
                            for ident in item.children_by_field_name("name"):
                                label = spelling(ident)
                                if spelling(field(item, "type")) in {
                                    "interface{}",
                                    "any",
                                }:
                                    self.fields.setdefault(name, set()).add(label)
                                if label in {
                                    "Password",
                                    "APIKey",
                                    "AccessToken",
                                    "PrivateKey",
                                } and 'json:"-"' not in spelling(field(item, "tag")):
                                    self.public_secrets.setdefault(name, set()).add(
                                        label
                                    )
            if node.type == "var_declaration":
                declarations.append(node)
        for name in custom_encoders:
            self.public_secrets.pop(name, None)
        # Model only simple template construction and explicit struct data
        # here. Package initialization is never executed.
        for decl in declarations:
            for spec in children(decl):
                rhs = children(field(spec, "value"))
                if len(rhs) != 1 or rhs[0].type not in {
                    "call_expression",
                    "composite_literal",
                }:
                    continue
                v = self.expr(rhs[0], self.globals, 0)
                if v.kind in {"html/template", "text/template"} or any(
                    m.kind == "internal" for _, m in v.members
                ):
                    self.globals[spelling(field(spec, "name"))] = v
                    if len(self.globals) > 128:
                        raise Limit("GLOBAL_LIMIT")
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
        if not v.trace or v.kind == "trusted":
            return v
        if len(v.trace) >= 24:
            raise Limit("TRACE_LIMIT")
        return replace(v, trace=(*v.trace, self.evidence(n, op)))

    def source(self, n: Node) -> Value:
        return Value(
            "input", (self.evidence(n, "HTTP request value"),), destination=True
        )

    def internal(self, n: Node, description: str, *, partial: bool = False) -> Value:
        return Value("internal", (self.evidence(n, description),), partial=partial)

    def emit(
        self,
        rule: str,
        n: Node,
        v: Value,
        partial: bool = False,
        *,
        rendered: Node | None = None,
    ) -> None:
        if (
            not v.trace
            or (
                v.kind != "input"
                and rule not in {"TLS", "LEGACY-API"}
                and not (v.kind == "internal" and rule == "DISCLOSURE")
            )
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
        confirmation: list[dict[str, object]] = []
        if rendered:
            title = (
                "Request data is trusted by a template rendered into an HTML response"
            )
            # The trust boundary precedes the render. Keep verification of
            # subsequent use separate from the source-to-conversion path.
            point = self.evidence(rendered, "Template executed into HTML response")
            confirmation.append({"scanner": "RepoAudit", "render": point.model_dump()})
        end = self.evidence(n, title)
        verification = "STRUCTURAL_MATCH"
        prefix = "RA-STRUCT-GO-"
        limit = "Only a local configuration assignment was observed. Runtime use and certificate checks in custom callbacks remain UNKNOWN."
        if rule == "LEGACY-API":
            title += " (" + v.literal + ")"
            limit = "Direct imported API call only. Runtime use, legacy protocol requirements and compensating controls are unknown."
        elif rule != "TLS":
            prefix = "RA-WEB-GO-"
            limit = "Bounded Go value propagation. Guards, runtime types, reachability and exploitability require review."
            flow = Flow(
                source=v.trace[0],
                supporting_evidence=list(v.trace[1:]),
                sink=end,
                status="inferred" if partial or v.partial else "verified",
                data_type=v.trace[0].indicator
                if rule == "DISCLOSURE"
                else "HTTP request input",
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
                scanner_evidence=confirmation,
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
        env: State = self.globals.copy()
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
        for result_param in children(field(fn, "result")):
            for ident in result_param.children_by_field_name("name"):
                env[spelling(ident)] = EMPTY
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
            elif self.flow and kind == "send_statement":
                channel = env.get(spelling(field(n, "channel")), EMPTY)
                val = self.expr(field(n, "value"), env, depth + 1)
                if channel.kind == "channel":
                    # Only one outstanding, same-scope buffered send is modelled.
                    new = (
                        EMPTY
                        if channel.members or val.kind != "input"
                        else replace(
                            channel,
                            members=(
                                ("front", self.via(val, n, "Buffered channel send")),
                            ),
                        )
                    )
                    self.replace_aliases(env, channel, new)
            elif self.flow and kind == "for_statement":
                clause = next(iter(children(n)), None)
                if clause and clause.type == "range_clause":
                    targets = children(field(clause, "left"))
                    source = self.expr(field(clause, "right"), env, depth + 1)
                    if len(targets) == 2 and source.kind == "environment":
                        scope = env.copy()
                        scope[spelling(targets[1])] = replace(source, kind="internal")
                        self.block(field(n, "body"), scope, depth + 1)
                env.update(dict.fromkeys(env, EMPTY))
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
                other = paths[-1].get(key, EMPTY)
                if candidate == other:
                    env[key] = candidate
                elif candidate.kind == other.kind == "input":
                    env[key] = replace(
                        candidate,
                        partial=True,
                        destination=False,
                        path_guard=candidate.path_guard or other.path_guard,
                    )
                else:
                    env[key] = EMPTY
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
        elif value.kind in {"true", "input", "trusted"}:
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
        if len(lhs) == 2 and len(vals) == 1 and vals[0].kind == "dial":
            vals = [EMPTY, replace(vals[0], kind="internal")]
        for i, key in enumerate(lhs):
            name = spelling(key)
            if not name or name == "_":
                continue
            value = vals[i] if i < len(vals) else EMPTY
            if not rhs:
                declared = self.qualified(spelling(field(n, "type")), env)
                if declared in {"bytes.Buffer", "strings.Builder"}:
                    value = Value("builder")
                elif self.flow and spelling(field(n, "type")) in {"interface{}", "any"}:
                    value = Value("dynamic")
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
                if value.kind in {"input", "internal"}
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
        if k == "func_literal":
            return Value("closure", constructor=n)
        if k == "call_expression":
            if self.rules:
                target = field(n, "function")
                if target and target.type == "selector_expression":
                    package = spelling(field(target, "operand"))
                    decl = self.import_nodes.get(package)
                    if decl is not None and package not in env:
                        api = (
                            self.imports[package]
                            + "."
                            + spelling(field(target, "field"))
                        )
                        if LEGACY_API.get(api) == len(children(field(n, "arguments"))):
                            self.emit(
                                "LEGACY-API",
                                n,
                                Value(
                                    "api",
                                    (self.evidence(decl, "Go import binding"),),
                                    literal=api,
                                ),
                            )
            if not self.flow and spelling(field(n, "function")) not in {
                "delete",
                "clear",
                "make",
            }:
                selector = field(n, "function")
                if selector and (
                    selector.type == "func_literal"
                    or env.get(spelling(selector), EMPTY).kind == "closure"
                ):
                    return self.call(n, env, depth)
                if selector and selector.type == "selector_expression":
                    self.expr(field(selector, "operand"), env, depth + 1)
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
                if a.kind == "internal" or b.kind == "internal":
                    return a if a.kind == "internal" else b
        elif k == "composite_literal":
            tls = (
                self.rules
                and self.qualified(spelling(field(n, "type")), env)
                == "crypto/tls.Config"
            )
            members = []
            type_name = spelling(field(n, "type"))
            for i, elem in enumerate(children(field(n, "body"))):
                v = self.expr(field(elem, "value") or elem, env, depth + 1)
                key = spelling(field(elem, "key"))
                if (
                    self.flow
                    and key in self.public_secrets.get(type_name, set())
                    and v.kind == "literal"
                    and v.literal
                    and v.literal.strip("*")
                    and v.literal.casefold()
                    not in {"redacted", "[redacted]", "<redacted>", "masked"}
                ):
                    v = self.internal(
                        elem,
                        "Populated credential field in serializable struct",
                        partial=True,
                    )
                if not tls and v.kind in {"input", "true", "trusted", "internal"}:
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
            if (
                members
                or type_name in self.fields
                or literal_type
                and literal_type.type == "struct_type"
            ):
                return Value("composite", literal=type_name, members=tuple(members))
            if self.qualified(spelling(field(n, "type")), env) == "net/http.Client":
                return Value("client")
        elif k == "unary_expression":
            inner = self.expr(field(n, "operand"), env, depth + 1)
            if (
                spelling(field(n, "operator")) == "<-"
                and inner.kind == "channel"
                and inner.members
            ):
                self.replace_aliases(env, inner, Value("channel"))
                return self.via(inner.members[0][1], n, "Buffered channel receive")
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

    def render(
        self,
        n: Node,
        template: Value,
        args: list[Node],
        writer: Value,
        data: Value,
        env: State,
    ) -> None:
        """Only simple, actually referenced placeholders in literal templates."""
        target = spelling(args[0])
        buffer = target[1:] if target.startswith("&") else ""
        if writer.kind != "html" and env.get(buffer, EMPTY).kind not in {
            "buffer",
            "builder",
        }:
            return
        if template.trace and template.constructor and writer.kind == "html":
            self.emit(
                "XSS",
                template.constructor,
                replace(template, kind="input"),
                True,
                rendered=n,
            )
            return
        body = template.literal
        if (
            not body
            or "{{/*" in body
            or re.search(r"\{\{[-\s]*(?:if|with|block|define|range)\b", body)
        ):
            return
        items = dict(data.members)
        for match in re.finditer(r"\{\{\s*\.(\w*)\s*\}\}", body):
            self.tick(0)
            label = match[1]
            v = (
                items.get("." + label, items.get('["' + label + '"]', EMPTY))
                if label
                else data
            )
            if template.kind == "text/template" and v.kind == "input":
                if buffer:
                    env[buffer] = replace(
                        self.via(v, n, "Unescaped template output to buffer"),
                        kind="buffer",
                        destination=False,
                    )
                else:
                    self.emit("XSS", n, v, True)
                return
            if (
                template.kind != "html/template"
                or writer.kind != "html"
                or v.kind != "trusted"
                or not v.constructor
            ):
                continue
            before = body[: match.start()].lower()
            if matches_slot(v.literal, before):
                self.emit(
                    "XSS",
                    v.constructor,
                    replace(v, kind="input"),
                    True,
                    rendered=n,
                )

    def disclosure(
        self,
        n: Node,
        env: State,
        full: str,
        method: str,
        base: Value,
        args: list[Node],
        values: list[Value],
    ) -> Value | None:
        """Internal sources stay separate from untrusted request data."""
        first = values[0] if values else EMPTY
        second = values[1] if len(values) > 1 else EMPTY
        if full in {"runtime/debug.Stack", "os.Hostname", "os.Getwd", "os.Environ"}:
            data = self.internal(
                n,
                "Runtime stack trace"
                if full == "runtime/debug.Stack"
                else "Process environment"
                if full == "os.Environ"
                else "Internal host metadata",
            )
            return replace(data, kind="environment") if full == "os.Environ" else data
        if full == "runtime.Stack" and args and spelling(args[0]) in env:
            env[spelling(args[0])] = self.internal(n, "Runtime stack trace")
        if full in {"net.Dial", "net.DialTimeout"}:
            return replace(
                self.internal(n, "Network connection error", partial=True), kind="dial"
            )
        if full == "database/sql.Open" and len(args) == 2:
            if (
                spelling(args[1]) in env
                and second.kind == "literal"
                and re.search(
                    r"(?i)\b(?:password|pwd)\s*=\s*\S+|:[^\s@/]+@", second.literal
                )
            ):
                env[spelling(args[1])] = self.internal(
                    n, "Credential-bearing database connection string", partial=True
                )
            return Value("database")
        if base.kind == "row" and method == "Scan":
            self.invalidate_addresses(args, env)
            return self.internal(n, "Database row error", partial=base.partial)
        if base.kind == "internal" and method == "Error":
            return self.via(base, n, "Diagnostic converted to text")
        if full in {"fmt.Errorf", "fmt.Sprintf", "fmt.Sprint"}:
            if (
                full == "fmt.Sprintf"
                and len(values) == 1
                and first.kind == "literal"
                and "%" not in first.literal
            ):
                return first
            detail = next((v for v in values if v.kind == "internal"), EMPTY)
            if detail.trace and (
                full == "fmt.Errorf" or not any(v.kind == "input" for v in values)
            ):
                return self.via(detail, n, "Formatted diagnostic")
        if full == "encoding/json.NewEncoder" and first.kind in {"html", "writer"}:
            return Value("response_encoder")
        if base.kind == "response_encoder" and method == "Encode":
            for _, member in first.members:
                if member.kind == "internal":
                    self.emit("DISCLOSURE", n, member)
        if (
            base.kind in {"writer", "html"}
            and method == "Write"
            and first.kind == "internal"
        ):
            self.emit("DISCLOSURE", n, first)
        if full in {
            "fmt.Fprintf",
            "fmt.Fprint",
            "fmt.Fprintln",
            "io.WriteString",
            "net/http.Error",
        } and first.kind in {"writer", "html"}:
            detail = next((v for v in values[1:] if v.kind == "internal"), EMPTY)
            if detail.trace:
                self.emit("DISCLOSURE", n, detail)

        return None

    def serialization(
        self,
        n: Node,
        env: State,
        full: str,
        method: str,
        base: Value,
        args: list[Node],
        first: Value,
        second: Value,
    ) -> Value | None:
        """Preserve the distinction between trusted template and ordinary text."""
        if full in {"html/template.New", "text/template.New"}:
            return Value(full.partition(".")[0])
        if full in {"html/template.Must", "text/template.Must"}:
            return first
        if (
            full
            in {
                "html/template.HTML",
                "html/template.JS",
                "html/template.URL",
                "html/template.CSS",
            }
            and first.kind == "input"
        ):
            return replace(
                first, kind="trusted", literal=full.partition(".")[2], constructor=n
            )
        if base.kind in {"html/template", "text/template"}:
            if method == "Parse" and first.kind in {"literal", "input"}:
                return replace(first, kind=base.kind, constructor=n)
            if method == "Execute" and len(args) == 2:
                self.render(n, base, args, first, second, env)
                return EMPTY

        if (
            full
            in {
                "bytes.NewReader",
                "bytes.NewBuffer",
                "strings.NewReader",
                "encoding/base64.StdEncoding.DecodeString",
                "encoding/base64.RawStdEncoding.DecodeString",
                "encoding/base64.URLEncoding.DecodeString",
                "encoding/base64.RawURLEncoding.DecodeString",
            }
            and first.kind == "input"
        ):
            return self.via(first, n, "Input adapter")
        if full == "encoding/gob.NewDecoder" and first.kind == "input":
            return replace(self.via(first, n, "Gob stream decoder"), kind="gob")
        if (
            base.kind == "gob"
            and method == "Decode"
            and len(args) == 1
            and spelling(field(args[0], "operator")) == "&"
        ):
            operand = field(args[0], "operand")
            dynamic = env.get(spelling(operand), EMPTY).kind == "dynamic"
            if operand and operand.type == "selector_expression":
                obj = env.get(spelling(field(operand, "operand")), EMPTY)
                dynamic = spelling(field(operand, "field")) in self.fields.get(
                    obj.literal, set()
                )
            if dynamic:
                self.emit("GOB", n, replace(base, kind="input"))

        return None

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
        if full in {"fmt.Sprintf", "fmt.Errorf"}:
            values = format_operands(values)
        elif full == "fmt.Fprintf":
            values = values[:1] + format_operands(values[1:])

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
        closure = (
            fn
            if fn and fn.type == "func_literal"
            else env.get(raw, EMPTY).constructor
            if env.get(raw, EMPTY).kind == "closure"
            else None
        )
        if closure and not args and not children(field(closure, "parameters")):
            # A local capture is read at invocation. Timing of deferred and
            # concurrent calls is not established by the syntax alone.
            scope = {
                name: replace(value, partial=True) if value.trace else value
                for name, value in env.items()
            }
            if raw in scope:
                scope[raw] = EMPTY
            before = scope.copy()
            shadowed: set[str] = {
                spelling(ident)
                for param in children(field(closure, "result"))
                for ident in param.children_by_field_name("name")
            }
            for ident_name in shadowed:
                scope[ident_name] = EMPTY
            body = field(closure, "body")
            result = self.block(body, scope, depth + 1)
            for group in children(body):
                for stmt in children(group):
                    self.tick(depth)
                    if stmt.type == "short_var_declaration":
                        shadowed.update(
                            spelling(item) for item in children(field(stmt, "left"))
                        )
                    elif stmt.type in {"var_declaration", "const_declaration"}:
                        shadowed.update(
                            spelling(item)
                            for spec in children(stmt)
                            for item in spec.children_by_field_name("name")
                        )
            for name, previous in before.items():
                if name not in shadowed and scope.get(name) is not previous:
                    env[name] = EMPTY
            return self.via(result or EMPTY, n, "Closure result")
        if not self.flow:
            return EMPTY
        if (
            raw == "make"
            and raw not in env
            and raw not in self.functions
            and len(args) == 2
            and args[0].type == "channel_type"
            and re.fullmatch(r"[1-9]\d*", spelling(args[1]))
        ):
            return Value("channel")
        transform = self.serialization(n, env, full, method, base, args, arg(), arg(1))
        if transform is not None:
            return transform

        detail = self.disclosure(n, env, full, method, base, args, values)
        if detail is not None:
            return detail

        if full == "os.Setenv" and arg().literal == "PATH":
            env["@path"] = self.via(arg(1), n, "Process executable search path changed")
        if full == "os.Clearenv" or full == "os.Unsetenv" and arg().literal == "PATH":
            env.pop("@path", None)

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

        if (
            raw in self.functions
            and raw not in env
            and any(v.kind in {"input", "internal"} for v in values)
        ):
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
        if base.kind in {"builder", "buffer", "diagnostic_buffer"}:
            if method in {"Write", "WriteString"} and arg().kind == "internal":
                env[key] = replace(
                    self.via(arg(), n, "Buffered diagnostic"), kind="diagnostic_buffer"
                )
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
            if method in {"Bytes", "String"} and base.kind == "diagnostic_buffer":
                return replace(base, kind="internal")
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
            env_path = env.get("@path", EMPTY)
            if (
                env_path.kind == "input"
                and program.kind == "literal"
                and program.literal
                and "/" not in program.literal
                and "\\" not in program.literal
            ):
                return replace(env_path, kind="pending", constructor=n, partial=True)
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
            if method in {"QueryRow", "QueryRowContext"}:
                return Value("row", partial=base.kind != "database")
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
        if base.kind == "headers" and method in {"Get", "Set", "Del"}:
            current = env.get(base.literal, EMPTY)
            if current.kind in {"writer", "html"}:
                headers = dict(current.members)
                name = arg().literal.lower()
                if method == "Get":
                    return self.via(headers.get(name, EMPTY), n, "Response header read")
                if not name:
                    self.replace_aliases(env, current, Value("writer"))
                    return EMPTY
                if method == "Set" and arg(1).kind == "input":
                    headers[name] = self.via(arg(1), n, "Response header set")
                    if len(headers) > MAX_MEMBERS:
                        raise Limit("MEMBER_LIMIT")
                else:
                    headers.pop(name, None)
                kind = current.kind
                if name == "content-type":
                    kind = (
                        "html"
                        if method == "Set"
                        and arg(1).literal.lower().split(";")[0].strip() == "text/html"
                        else "writer"
                    )
                self.replace_aliases(
                    env, current, Value(kind, members=tuple(headers.items()))
                )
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
