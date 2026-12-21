"""Bounded Rust request tracing and independent checks of explicit API calls."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from .language_ir import child, parser, txt
from .models import Evidence, Finding, Flow, Report

RULE_VERSION = "0.3.1-rust-request-2"
MAX_BYTES = 256 * 1024
MAX_NODES = 25000
MAX_FILE = 64
MAX_TOTAL = 4096
REQUEST_METHODS = {
    "param",
    "path_param",
    "query_param",
    "query_string",
    "header",
    "cookie",
    "body_str",
    "body_bytes",
}
FILESYSTEM = {
    "read",
    "read_to_string",
    "read_dir",
    "metadata",
    "write",
    "remove_file",
    "remove_dir",
    "create_dir_all",
    "File::open",
    "File::create",
}
COMMANDS = {"std::process::Command::new", "tokio::process::Command::new"}
SHELL_FLAGS = {
    "sh": "-c",
    "bash": "-c",
    "zsh": "-c",
    "dash": "-c",
    "cmd": "/c",
    "cmd.exe": "/c",
    "powershell": "-command",
    "pwsh": "-command",
}
# The primary evidence describes an operation, never an assertion about runtime behavior.
RULES = {
    "PATH": (
        22,
        "Request value reaches a filesystem path",
        "Resolve the intended path under an approved root and enforce confinement at access time.",
    ),
    "COMMAND": (
        78,
        "Request value selects a program or reaches shell command text",
        "Select a fixed program and pass validated arguments without a command interpreter.",
    ),
    "HTML": (
        79,
        "Request value reaches an HTML response candidate",
        "Check the actual response type and apply context-appropriate encoding to interpolated values.",
    ),
    "SQL": (
        89,
        "Request value reaches SQL query text",
        "Bind values separately and allowlist identifiers before building SQL text.",
    ),
    "SSRF": (
        918,
        "Request value controls an HTTP destination",
        "Allowlist destinations and revalidate resolved addresses and redirects.",
    ),
    "TLS": (
        295,
        "TLS builder accepts invalid server certificates",
        "Keep certificate validation enabled and configure trusted issuers explicitly.",
    ),
    "CRYPTO": (
        327,
        "Legacy cipher constructor",
        "Check security requirements and migrate to an approved authenticated encryption API.",
    ),
}


class _Limit(Exception):
    pass


@dataclass(frozen=True)
class _Value:
    path: tuple[Evidence, ...] = ()
    request: bool = False
    html: bool = False
    fixed_origin: bool = False
    fields: dict[str, _Value] = field(default_factory=dict)


EMPTY = _Value()


def _args(call: Node) -> list[Node]:
    args = child(call, "arguments")
    return [x for x in args.named_children if not x.is_extra] if args else []


def _operand(n: Node) -> Node | None:
    return child(n, "value") or next(
        (x for x in n.named_children if not x.is_extra), None
    )


def _method(call: Node) -> tuple[Node | None, str]:
    fn = child(call, "function")
    if not fn or fn.type != "field_expression":
        return None, ""
    return child(fn, "value"), txt(child(fn, "field"))


def _literal(item: Node) -> str | None:
    if item.type != "string_literal" or item.end_byte - item.start_byte > 1024:
        return None
    return txt(item)[1:-1]


def _returned(n: Node) -> bool:
    """An inferred HTML response must leave the handler, not just be built."""
    parent = n.parent
    if parent and parent.type == "return_expression":
        return True
    if not parent or parent.type != "block":
        return False
    return (
        next((x for x in reversed(parent.named_children) if not x.is_extra), None) == n
    )


class _Inspect:
    def __init__(self, name: str, data: bytes, report: Report) -> None:
        self.name, self.report = name, report
        self.lines = data.split(b"\n")
        self.digests: dict[int, str] = {}
        self.aliases: dict[str, str] = {}
        self.bindings: dict[str, _Value] = {}
        self.count = 0
        self.gaps = 0

    def evidence(self, n: Node, kind: str) -> Evidence:
        row, col = n.start_point
        line = self.lines[row].removesuffix(b"\r")
        if row not in self.digests:
            self.digests[row] = hashlib.sha256(line).hexdigest()
        return Evidence(
            file=self.name,
            line=row + 1,
            column=len(line[:col].decode()) + 1,
            digest=self.digests[row],
            indicator=kind,
        )

    def via(self, value: _Value, n: Node, label: str) -> _Value:
        if not value.path:
            return value
        if len(value.path) >= 16:
            self.gaps += 1
            return EMPTY
        return replace(value, path=(*value.path, self.evidence(n, label)))

    def emit(self, rule: str, call: Node, value: _Value | None = None) -> None:
        if value is not None and not value.path:
            return
        total = self.report.metadata.get("rust_quality_findings", 0)
        if self.count >= MAX_FILE or not isinstance(total, int) or total >= MAX_TOTAL:
            raise _Limit("finding budget")
        self.count += 1
        self.report.metadata["rust_quality_findings"] = total + 1
        cwe, title, recommendation = RULES[rule]
        sink = self.evidence(call, title)
        steps = list(value.path) if value else []
        if steps:
            self.report.flows.append(
                Flow(
                    source=steps[0],
                    supporting_evidence=steps[1:],
                    transformations=[e.indicator for e in steps[1:]],
                    sink=sink,
                    data_type="HTTP request input",
                    status="verified",
                    confidence="MEDIUM",
                    destination=title,
                )
            )
        self.report.findings.append(
            Finding(
                id=("RA-WEB-" if steps else "RA-STRUCT-") + "RUST-" + rule,
                category="Scanner Finding" if steps else "Cryptography",
                title=title,
                evidence=sink,
                supporting_evidence=steps,
                severity="MEDIUM",
                confidence="MEDIUM",
                recommendation=recommendation,
                weaknesses=[f"CWE-{cwe}"],
                verification="STATIC_PATH_VERIFIED" if steps else "HEURISTIC_MATCH",
                detection_method="STATIC_DATA_FLOW" if steps else "STRUCTURAL_ANALYSIS",
                classification_basis=("RUST_REQUEST_TO_" if steps else "RUST_API_")
                + rule,
                analysis_limit="File-local Rust syntax only. Types, external validation, response content type and runtime reachability are unconfirmed.",
            )
        )

    def import_name(self, n: Node, prefix: str = "", depth: int = 0) -> None:
        if depth > 32 or len(prefix) > 2048:
            raise _Limit("import budget")
        if n.type == "scoped_use_list":
            group = child(n, "list")
            if group:
                for sub in group.named_children:
                    self.import_name(
                        sub, prefix + txt(child(n, "path")) + "::", depth + 1
                    )
        elif n.type in {"identifier", "scoped_identifier"}:
            path = prefix + txt(n)
            self.aliases[path.split("::")[-1]] = path

    def api(self, call: Node) -> str:
        fn = child(call, "function")
        if not fn or fn.type not in {"identifier", "scoped_identifier"}:
            return ""
        first, sep, rest = txt(fn).partition("::")
        return self.aliases.get(first, first) + sep + rest

    def structure(self, call: Node) -> None:
        api = self.api(call)
        owner, _, method = api.rpartition("::")
        if owner in {"des::Des", "rc4::Rc4"} and method in {"new", "new_from_slice"}:
            self.emit("CRYPTO", call)
        receiver, method = _method(call)
        if (
            receiver
            and method == "danger_accept_invalid_certs"
            and self.api(receiver)
            in {
                "reqwest::Client::builder",
                "reqwest::blocking::Client::builder",
                "native_tls::TlsConnector::builder",
            }
            and [txt(x) for x in _args(call)] == ["true"]
        ):
            fn = child(call, "function")
            self.emit("TLS", (child(fn, "field") if fn else None) or call)

    def request(self, n: Node) -> _Value:
        return _Value(path=(self.evidence(n, "HTTP request accessor"),))

    def format_arg(self, nodes: list[Node]) -> _Value:
        # Macro token trees are not Rust expression trees. Accept a small grammar
        # of whole arguments only, never search for names inside raw strings.
        if nodes and nodes[0].type == "&":
            nodes = nodes[1:]
        if not nodes or nodes[0].type != "identifier":
            return EMPTY
        base = self.bindings.get(txt(nodes[0]), EMPTY)
        if len(nodes) == 1:
            return base
        if len(nodes) in (3, 4) and nodes[1].type == ".":
            key = txt(nodes[2])
            if len(nodes) == 3:
                return base.fields.get(key, EMPTY)
            if (
                nodes[3].type == "token_tree"
                and base.request
                and key in REQUEST_METHODS
            ):
                return self.request(nodes[0])
        return EMPTY

    def formatted(self, n: Node) -> _Value:
        if txt(child(n, "macro")) not in {"format", "std::format"}:
            return EMPTY
        tokens = n.named_children[-1]
        parts: list[list[Node]] = [[]]
        for token in tokens.children[1:-1]:
            if token.type == ",":
                parts.append([])
            elif not token.is_extra:
                parts[-1].append(token)
        if len(parts[0]) != 1:
            return EMPTY
        template = _literal(parts[0][0])
        if not template:
            return EMPTY
        # An explicit named argument shadows an implicit capture even if its
        # right-hand expression is a constant or cannot be resolved.
        named: dict[str, _Value] = {}
        positional: list[_Value] = []
        for part in parts[1:]:
            if len(part) >= 3 and part[0].type == "identifier" and part[1].type == "=":
                named[txt(part[0])] = self.format_arg(part[2:])
            elif part:
                positional.append(self.format_arg(part))
        # Escaped braces are literal. Explicit indices don't advance the cursor.
        template = template.replace("{{", "").replace("}}", "")
        supplied = iter(positional)
        for placeholder in re.finditer(
            r"\{([a-zA-Z_]\w*|[0-9]+)?(?::[^{}]*)?\}", template
        ):
            key = placeholder.group(1)
            if not key:
                val = next(supplied, EMPTY)
            elif key.isdigit():
                idx = int(key)
                val = positional[idx] if idx < len(positional) else EMPTY
            else:
                val = named.get(key, self.bindings.get(key, EMPTY))
            if val.path:
                result = self.via(val, n, "Rust format interpolation")
                return replace(
                    result,
                    html=bool(re.search(r"<[A-Za-z][^<>]*>", template)),
                    fixed_origin=bool(
                        re.match(r"(?i)https?://[A-Za-z0-9.-]+(?::\d+)?[/?#]", template)
                    ),
                )
        return EMPTY

    def command(self, call: Node, n: Node) -> None:
        groups: list[list[Node]] = []
        while n.type == "call_expression":
            receiver, method = _method(n)
            if not receiver:
                break
            args = _args(n)
            if method == "arg" and len(args) == 1:
                groups.append(args)
            elif (
                method == "args"
                and len(args) == 1
                and args[0].type == "array_expression"
            ):
                groups.append(args[0].named_children)
            elif method not in {
                "stdout",
                "stdin",
                "stderr",
                "current_dir",
                "env",
                "env_clear",
            }:
                return
            n = receiver
        if self.api(n) not in COMMANDS:
            return
        program = _args(n)
        if len(program) != 1:
            return
        exe = _literal(program[0])
        if not exe:
            self.emit("COMMAND", call, self.expr(program[0]))
            return
        flag = SHELL_FLAGS.get(exe.rsplit("/", 1)[-1])
        args = [a for group in reversed(groups) for a in group]
        if not flag or len(args) < 2:
            return
        actual = _literal(args[0]) or ""
        if (actual if flag == "-c" else actual.lower()) == flag:
            self.emit("COMMAND", call, self.expr(args[1]))

    def call(self, n: Node) -> _Value:
        receiver, method = _method(n)
        if receiver and method in {"output", "spawn", "status"}:
            self.command(n, receiver)
            return EMPTY
        if receiver and method in {
            "clear",
            "truncate",
            "replace_range",
            "retain",
            "drain",
            "remove",
        }:
            self.stop()
            return EMPTY
        base = self.expr(receiver)
        raw = _args(n)
        if any(
            a.type == "reference_expression"
            and any(item.type == "mutable_specifier" for item in a.named_children)
            for a in raw
        ):
            self.stop()
            return EMPTY
        args = [self.expr(a) for a in raw]
        first = args[0] if args else EMPTY
        if base.request and method in REQUEST_METHODS:
            return self.request(n)
        if method in {
            "to_string",
            "as_str",
            "as_ref",
            "clone",
            "trim",
            "unwrap",
            "to_owned",
            "into_owned",
            "to_path_buf",
        }:
            return base
        if method == "join":
            return self.via(base if base.path else first, n, "Path join")
        api = self.api(n)
        if api in {"std::path::Path::new", "std::path::PathBuf::from", "String::from"}:
            return first
        if any(
            api.startswith(prefix) and api[len(prefix) :] in FILESYSTEM
            for prefix in ("std::fs::", "tokio::fs::")
        ):
            self.emit("PATH", n, first)
        elif api in {
            "sqlx::query",
            "sqlx::query_as",
            "sqlx::query_scalar",
            "diesel::sql_query",
        }:
            self.emit("SQL", n, first)
        elif (
            api in {"reqwest::get", "reqwest::blocking::get"} and not first.fixed_origin
        ):
            self.emit("SSRF", n, first)
        elif api in {
            "axum::response::Html",
            "actix_web::web::Html::new",
            "rocket::response::content::RawHtml",
        } or (
            first.html
            and _returned(n)
            and (
                api.endswith(("Response::ok", "Response::html"))
                or (
                    method == "body"
                    and receiver
                    and self.api(receiver).endswith("HttpResponse::Ok")
                )
            )
        ):
            self.emit("HTML", n, first)
        elif base.path or any(x.path for x in args):
            self.gaps += 1
        return EMPTY

    def expr(self, n: Node | None) -> _Value:
        if n is None:
            return EMPTY
        if n.type == "identifier":
            return self.bindings.get(txt(n), EMPTY)
        if n.type == "field_expression":
            member = self.expr(child(n, "value")).fields.get(
                txt(child(n, "field")), EMPTY
            )
            return self.via(member, n, "Struct field read")
        if n.type == "struct_expression" and (body := child(n, "body")):
            members = {}
            for item in body.named_children:
                if item.type == "field_initializer":
                    members[txt(child(item, "field"))] = self.expr(child(item, "value"))
                elif item.type == "shorthand_field_initializer":
                    members[txt(item)] = self.bindings.get(txt(item), EMPTY)
            return _Value(fields=members)
        if n.type == "call_expression":
            return self.call(n)
        if n.type == "macro_invocation":
            return self.formatted(n)
        if n.type in {
            "reference_expression",
            "await_expression",
            "try_expression",
            "return_expression",
            "expression_statement",
            "parenthesized_expression",
        }:
            return self.expr(_operand(n))
        if n.type in {"let_declaration", "assignment_expression"}:
            target = child(n, "pattern", "left")
            value = self.expr(child(n, "value", "right"))
            if target and target.type == "_":
                return EMPTY
            if target and target.type == "identifier":
                self.bindings[txt(target)] = self.via(value, n, "Local binding")
            else:
                self.stop()
        elif n.type in {"match_expression", "if_expression"}:
            self.expr(child(n, "value", "condition"))
            self.stop()
        elif n.type in {
            "block",
            "loop_expression",
            "while_expression",
            "for_expression",
            "compound_assignment_expr",
        }:
            self.stop()
        return EMPTY

    def stop(self) -> None:
        # Do not propagate stale values past unmodeled guards or mutations.
        self.bindings.clear()
        self.gaps += 1

    def function(self, n: Node) -> None:
        params, body = child(n, "parameters"), child(n, "body")
        if not params or not body:
            return
        self.bindings = {}
        response = txt(child(n, "return_type"))
        for p in params.named_children:
            target = child(p, "pattern")
            ty = txt(child(p, "type"))
            if (
                target
                and target.type == "identifier"
                and (
                    re.search(r"\b(?:Http|Web|Service)?Request$", ty)
                    or (
                        re.search(r"\b\w+Request$", ty)
                        and re.search(r"\b\w*Response$", response)
                    )
                )
            ):
                self.bindings[txt(target)] = _Value(request=True)
        if not self.bindings:
            return
        for stmt in body.named_children:
            self.expr(stmt)
            if (
                not self.bindings
                or stmt.type == "return_expression"
                or (
                    stmt.type == "expression_statement"
                    and (op := _operand(stmt))
                    and op.type == "return_expression"
                )
            ):
                break

    def analyze(self, root: Node, flow: bool, rules: bool) -> None:
        stack = [(root, 0)]
        count = 0
        functions, calls = [], []
        while stack:
            n, depth = stack.pop()
            count += 1
            if (
                count > MAX_NODES
                or depth > 60
                or (
                    n.type in {"identifier", "field_identifier"}
                    and n.end_byte - n.start_byte > 512
                )
            ):
                raise _Limit("syntax budget")
            if n.type == "function_item" and flow:
                functions.append(n)
            if (
                n.type == "use_declaration"
                and n.parent == root
                and (arg := child(n, "argument"))
            ):
                self.import_name(arg)
            if rules and n.type == "call_expression":
                calls.append(n)
            stack.extend((x, depth + 1) for x in reversed(n.named_children))
        for call in calls:
            self.structure(call)
        for fn in functions:
            self.function(fn)


def inspect_rust(
    name: str,
    source: str,
    report: Report,
    *,
    enable_flow: bool = True,
    enable_rules: bool = True,
) -> None:
    if not name.lower().endswith(".rs") or not (enable_flow or enable_rules):
        return
    data = source.encode()
    inspector = _Inspect(name, data, report)
    status, reason = "ANALYZED", "bounded syntax and request trace"
    try:
        if len(data) > MAX_BYTES or any(len(line) > 16384 for line in inspector.lines):
            raise _Limit("file size")
        root = parser(".rs").parse(data).root_node
        if root.has_error:
            status, reason = "FAILED", "Rust parser error"
        else:
            inspector.analyze(root, enable_flow, enable_rules)
            if inspector.gaps:
                status, reason = (
                    "PARTIAL",
                    "unresolved call, control flow or assignment",
                )
    except _Limit as exc:
        status, reason = "BUDGET_EXHAUSTED", str(exc)
    except (ValueError, RecursionError, OverflowError):
        status, reason = "FAILED", "Rust interpretation failed"
    records = report.metadata.setdefault("rust_quality_files", {})
    if isinstance(records, dict):
        records[name] = {
            "status": status,
            "reason": reason,
            "barriers": inspector.gaps,
            "findings": inspector.count,
        }
