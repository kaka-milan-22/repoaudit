"""Bounded, same-module abstract interpretation of Python HTTP inputs.

Only the supplied AST is interpreted. Never resolve imports on disk or execute
a decorator, application function, constant expression or dynamic source.
"""

import ast
import hashlib
import re
from dataclasses import dataclass, field, replace
from string import Formatter

from .flow import source_column
from .models import Check, Evidence, Finding, Flow, Report

RULE_VERSION = "0.3.1-python-web-3"
MAX_STEPS = 32_000
MAX_FIELDS = 64
MAX_LOCALS = 512
MAX_TRACE = 16
MAX_CALL_DEPTH = 5
MAX_HITS = 64
MAX_REPORT_HITS = 4096
MAX_LITERAL = 512

RULES = {
    "PATH": (
        22,
        "Request data in a file path",
        "Resolve and confine paths to a trusted root at file access time.",
    ),
    "COMMAND": (
        78,
        "Request data controls process execution",
        "Use a fixed executable and separate non-shell arguments.",
    ),
    "SQL": (
        89,
        "Request data in SQL text",
        "Use bound parameters for values and an allowlist for identifiers.",
    ),
    "CODE": (
        94,
        "Request data used as program text",
        "Replace dynamic code generation with a fixed dispatch table.",
    ),
    "EVAL": (
        95,
        "Request data used as an expression",
        "Use a data-only parser instead of evaluating input.",
    ),
    "SSRF": (
        918,
        "Request data controls an outbound URL",
        "Restrict destination, scheme, resolved addresses and redirects.",
    ),
    "DESERIALIZATION": (
        502,
        "Request data enters an unsafe deserializer",
        "Accept only a data-only format and validate its schema.",
    ),
}
_FIELD_SOURCES = {
    "args",
    "form",
    "values",
    "headers",
    "cookies",
    "files",
    "data",
    "json",
    "query_string",
    "query_params",
    "path_params",
    "body",
    "GET",
    "POST",
    "META",
    "COOKIES",
}
_REQUESTS = {"flask.request", "quart.request", "bottle.request"}
_BUILTINS = {"open", "eval", "exec", "compile", "str", "bytes", "dict"}
_FILE_APIS = {
    "open",
    "builtins.open",
    "io.open",
    "os.open",
    "codecs.open",
    "os.remove",
    "os.unlink",
    "os.stat",
    "os.path.exists",
    "flask.send_file",
    "shutil.rmtree",
}
_SUBPROCESS = {
    "subprocess." + n for n in ("Popen", "call", "run", "check_call", "check_output")
}
_HTTP = {
    f"{m}.{f}"
    for m in ("requests", "httpx")
    for f in ("get", "post", "put", "delete", "patch", "head", "options")
}
_TRANSFORMS = {
    "str",
    "bytes",
    "html.escape",
    "markupsafe.escape",
    "urllib.parse.unquote",
    "urllib.parse.unquote_plus",
    "urllib.parse.urlparse",
    "urllib.parse.urlsplit",
    "base64.b64decode",
    "base64.b64encode",
    "base64.urlsafe_b64decode",
    "base64.urlsafe_b64encode",
    "os.path.normpath",
    "os.path.abspath",
    "os.path.realpath",
    "os.path.expanduser",
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"}
type Key = str | int | tuple[str, str]
type Function = ast.FunctionDef | ast.AsyncFunctionDef


class Limit(Exception):
    """Controlled loss of coverage, reported once per file."""


@dataclass(frozen=True, slots=True, eq=False)
class Value:
    ref: str = ""
    trace: tuple[Evidence, ...] = ()
    partial: bool = False
    literal: str | int | None = None
    prefix: str = ""
    fields: dict[Key, "Value"] = field(default_factory=dict)
    function: Function | None = None
    resolved: bool = False
    imported: bool = False
    constructed: bool = False
    delimiters: frozenset[tuple[str, str]] = frozenset()


EMPTY = Value()
# Mapping keys otherwise come from scalar literals. Keep unknown writes and
# known subsequent deletions distinct from a key with an unknown value.
ANY_ENTRY = ("mapping", "*")
ABSENT = Value(ref="absent")
type Scope = dict[str, Value]

_EXTERNAL_RESULT = "Unresolved method result from imported constructor or factory"


def literal_constraints(
    condition: ast.expr, truth: bool = False, depth: int = 0
) -> list[tuple[str, str, str]]:
    """Facts implied on the surviving side of a terminating guard.

    Only conjunctions of required predicates are useful. An alternative
    predicate, mutation or unsupported expression cannot certify containment.
    """
    if depth >= 8:
        return []
    if isinstance(condition, ast.UnaryOp) and isinstance(condition.op, ast.Not):
        return literal_constraints(condition.operand, not truth, depth + 1)
    if isinstance(condition, ast.BoolOp) and isinstance(condition.op, ast.And) == truth:
        facts: list[tuple[str, str, str]] = []
        for term in condition.values:
            required = literal_constraints(term, truth, depth + 1)
            if not required or len(facts) + len(required) > MAX_FIELDS:
                return []
            facts.extend(required)
        return facts
    if (
        truth
        and isinstance(condition, ast.Call)
        and isinstance(condition.func, ast.Attribute)
        and condition.func.attr in {"startswith", "endswith"}
        and isinstance(condition.func.value, ast.Name)
        and not condition.keywords
        and len(condition.args) == 1
        and isinstance(condition.args[0], ast.Constant)
        and isinstance(condition.args[0].value, str)
        and condition.args[0].value in ("'", '"')
    ):
        return [(condition.func.value.id, condition.args[0].value, condition.func.attr)]
    if (
        isinstance(condition, ast.Compare)
        and len(condition.ops) == 1
        and isinstance(condition.ops[0], ast.NotIn if truth else ast.In)
        and isinstance(condition.left, ast.Constant)
        and isinstance(condition.left.value, str)
        and condition.left.value in ("'", '"')
        and isinstance(value := condition.comparators[0], ast.Subscript)
        and isinstance(value.value, ast.Name)
        and isinstance(s := value.slice, ast.Slice)
        and s.step is None
        and isinstance(s.lower, ast.Constant)
        and s.lower.value == 1
        and isinstance(s.upper, ast.UnaryOp)
        and isinstance(s.upper.op, ast.USub)
        and isinstance(s.upper.operand, ast.Constant)
        and s.upper.operand.value == 1
    ):
        return [(value.value.id, condition.left.value, "excluded_inside")]
    return []


def literal_only(value: Value) -> bool:
    # A matching delimiter at both ends with none inside leaves a single
    # string-literal token or invalid syntax. No quote can close it early.
    return any(
        all(
            (q, fact) in value.delimiters
            for fact in ("startswith", "endswith", "excluded_inside")
        )
        for q in ("'", '"')
    )


def constant(x: object) -> Value:
    if isinstance(x, str) and len(x) <= MAX_LITERAL:
        return Value(literal=x, prefix=x)
    if isinstance(x, int) and x.bit_length() <= 63:
        return Value(literal=x)
    return EMPTY


def first(values: list[Value]) -> Value:
    return next((v for v in values if v.trace), EMPTY)


def interpreter(v: Value) -> bool:
    return (
        isinstance(v.literal, str)
        and v.literal.replace("\\", "/").rsplit("/", 1)[-1].lower() in _SHELLS
    )


def combine(values: list[Value]) -> Value:
    v = first(values)
    if not v.trace:
        return EMPTY
    prefix = ""
    for part in values:
        prefix = (prefix + part.prefix)[:MAX_LITERAL]
        if not isinstance(part.literal, str):
            break
    return Value(trace=v.trace, partial=v.partial, prefix=prefix)


def formatted(obj: Value, args: list[Value], kw: Scope) -> Value:
    """Read placeholder names only. Never perform formatting or field lookup on objects."""
    parts = []
    index = 0
    if isinstance(obj.literal, str):
        try:
            for text, name, spec, conversion in Formatter().parse(obj.literal):
                parts.append(constant(text))
                if name is None:
                    continue
                if spec and "{" in spec:
                    break
                if not name:
                    item = args[index]
                    index += 1
                elif name.isdecimal():
                    item = args[int(name)]
                elif name.isidentifier():
                    item = kw[name]
                else:
                    break
                # Conversion or padding can invalidate a previously known prefix.
                if spec or conversion:
                    item = Value(trace=item.trace, partial=item.partial)
                parts.append(item)
            else:
                return combine(parts)
        except (IndexError, KeyError, ValueError):
            pass
    return Value(trace=first([obj, *args, *kw.values()]).trace, partial=True)


def substituted(obj: Value, args: list[Value], kw: Scope) -> Value:
    if len(args) < 2:
        return EMPTY
    old, new = args[:2]
    count = args[2] if len(args) >= 3 else kw.get("count", constant(-1))
    if count.literal == 0:
        return obj
    if obj.trace:
        return Value(trace=obj.trace, partial=obj.partial)
    if not new.trace:
        return EMPTY
    if isinstance(obj.literal, str) and isinstance(old.literal, str):
        index = obj.literal.find(old.literal)
        if index < 0:
            return obj
        return Value(
            trace=new.trace,
            partial=new.partial or count.literal is None,
            prefix=obj.literal[:index],
        )
    return Value(trace=new.trace, partial=True)


def compare(op: ast.cmpop, left: Value, right: Value) -> bool | None:
    a, b = left.literal, right.literal
    if a is None:
        return None
    if isinstance(op, (ast.In, ast.NotIn)):
        if isinstance(a, str) and isinstance(b, str):
            result = a in b
        elif right.ref == "sequence" and all(
            e.literal is not None for e in right.fields.values()
        ):
            result = any(a == e.literal for e in right.fields.values())
        else:
            return None
        return not result if isinstance(op, ast.NotIn) else result
    if b is None:
        return None
    if isinstance(op, ast.Eq):
        return a == b
    if isinstance(op, ast.NotEq):
        return a != b
    if isinstance(a, int) and isinstance(b, int):
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.GtE):
            return a >= b
        if isinstance(op, ast.LtE):
            return a <= b
    return None


class Analyzer:
    def __init__(self, name: str, source: str, report: Report, remaining: int):
        self.name = name
        self.lines = source.split("\n")
        self.report = report
        self.remaining = remaining
        self.steps = 0
        self.globals: Scope = {}
        self.env = self.globals
        self.returns: list[Value] = []
        self.stack: list[Function] = []
        self.loop_exits: list[tuple[list[Scope], list[Scope]]] = []
        self.uncertain = 0
        self.seen: set[tuple[str, int, int, int, int | None]] = set()

    def tick(self, cost: int = 1) -> None:
        self.steps += cost
        if self.steps > MAX_STEPS:
            raise Limit("steps")

    def ev(self, n: ast.expr | ast.stmt, tag: str) -> Evidence:
        line = self.lines[n.lineno - 1].rstrip("\r")
        self.tick(1 + len(line) // 128)
        return Evidence(
            file=self.name,
            line=n.lineno,
            column=source_column(line, n.col_offset),
            digest=hashlib.sha256(line.encode()).hexdigest(),
            indicator=tag,
        )

    def step(self, v: Value, n: ast.expr | ast.stmt, tag: str) -> Value:
        if not v.trace or v.trace[-1].line == n.lineno:
            return v
        if len(v.trace) >= MAX_TRACE:
            raise Limit("trace")
        return replace(v, trace=(*v.trace, self.ev(n, tag)))

    def emit(self, kind: str, n: ast.Call, v: Value) -> None:
        if not v.trace:
            return
        if self.uncertain:
            v = replace(v, partial=True)
        key = kind, n.lineno, n.col_offset, v.trace[0].line, v.trace[0].column
        if key in self.seen:
            return
        if len(self.seen) >= min(MAX_HITS, self.remaining):
            raise Limit("findings")
        cwe, title, advice = RULES[kind]
        sink = self.ev(n, title)
        flow = Flow(
            source=v.trace[0],
            supporting_evidence=list(v.trace[1:]),
            sink=sink,
            data_type="HTTP request input",
            destination=title,
            confidence="MEDIUM" if v.partial else "HIGH",
            status="inferred" if v.partial else "verified",
        )
        self.report.flows.append(flow)
        self.report.findings.append(
            Finding(
                id="RA-WEB-" + kind,
                severity="MEDIUM",
                category="Scanner Finding",
                confidence="LOW" if v.partial else "MEDIUM",
                title=title,
                evidence=sink,
                supporting_evidence=list(v.trace),
                weaknesses=[f"CWE-{cwe}"],
                recommendation=advice,
                classification_basis="PYTHON_HTTP_INPUT_TO_" + kind,
                verification=flow.verification,
                detection_method="STATIC_DATA_FLOW",
                analysis_limit="Bounded Python AST value flow. Check request control, branch feasibility, validation and runtime configuration."
                + (" Includes an unresolved operation." if v.partial else ""),
            )
        )
        self.seen.add(key)

    def merge(self, a: Value, b: Value) -> Value:
        if a is b:
            return a
        self.tick()
        if a.fields or b.fields:
            if len(a.fields) + len(b.fields) > 2 * MAX_FIELDS:
                raise Limit("fields")
            fields = {
                k: self.merge(a.fields.get(k, EMPTY), b.fields.get(k, EMPTY))
                for k in a.fields.keys() | b.fields.keys()
            }
            if len(fields) > MAX_FIELDS:
                raise Limit("fields")
            return Value(ref=a.ref if a.ref == b.ref else "", fields=fields)
        if interpreter(a) and interpreter(b):
            return Value(ref="shell")
        if a.literal is not None and a.literal == b.literal:
            return a
        if a.trace and b.trace:
            return replace(
                a,
                partial=a.partial or b.partial,
                prefix=a.prefix if a.prefix == b.prefix else "",
                delimiters=a.delimiters & b.delimiters,
            )
        if a.trace or b.trace:
            traced = a if a.trace else b
            return (
                replace(traced, delimiters=frozenset()) if traced.delimiters else traced
            )
        return Value(ref=a.ref) if a.ref == b.ref else EMPTY

    def update(self, obj: Value, fields: dict[Key, Value]) -> None:
        if len(fields) > MAX_FIELDS:
            raise Limit("fields")
        new = replace(obj, fields=fields)
        self.tick(len(self.env))
        for k, v in self.env.items():
            if v is obj:
                self.env[k] = new

    def delete_key(self, obj: Value, key: Key) -> None:
        fields = dict(obj.fields)
        if ANY_ENTRY in fields:
            fields[key] = ABSENT
        else:
            fields.pop(key, None)
        self.update(obj, fields)

    def mapping_read(
        self, obj: Value, key: Key | None, default: Value = EMPTY
    ) -> Value:
        if key is None:
            possible = first([*obj.fields.values(), default])
            return Value(trace=possible.trace, partial=True)
        entry = obj.fields.get(key, obj.fields.get(ANY_ENTRY, default))
        return default if entry is ABSENT else entry

    def assign(self, n: ast.expr, v: Value) -> None:
        if v.delimiters:
            v = replace(v, delimiters=frozenset())
        if self.uncertain and v.trace:
            v = replace(v, partial=True)
        if isinstance(n, ast.Name):
            self.env[n.id] = self.step(v, n, "Local binding")
            if len(self.env) > MAX_LOCALS:
                raise Limit("locals")
        elif isinstance(n, (ast.Tuple, ast.List)):
            for i, item in enumerate(n.elts):
                self.assign(item, v.fields.get(i, EMPTY))
        elif isinstance(n, (ast.Subscript, ast.Attribute)):
            obj = self.expr(n.value)
            if obj is EMPTY or not isinstance(n.value, ast.Name):
                return
            key = n.attr if isinstance(n, ast.Attribute) else self.expr(n.slice).literal
            if key is not None:
                self.update(obj, {**obj.fields, key: self.step(v, n, "Field write")})

    def binary(self, a: Value, op: ast.operator, b: Value) -> Value:
        x, y = a.literal, b.literal
        if isinstance(x, int) and isinstance(y, int):
            if isinstance(op, ast.Add):
                return constant(x + y)
            if isinstance(op, ast.Sub):
                return constant(x - y)
            if isinstance(op, ast.Mult):
                return constant(x * y)
        if isinstance(op, ast.Add) and isinstance(x, str) and isinstance(y, str):
            return constant(x + y)
        if isinstance(op, ast.Div) and a.ref == "path":
            return replace(combine([a, b]), ref="path")
        if isinstance(op, (ast.Add, ast.Mod)):
            return combine([a, b])
        return EMPTY

    def expr(self, n: ast.expr | None) -> Value:
        self.tick()
        if isinstance(n, ast.Name):
            return self.env.get(n.id, Value(ref=n.id) if n.id in _BUILTINS else EMPTY)
        if isinstance(n, ast.Constant):
            return constant(n.value)
        if isinstance(n, ast.Attribute):
            obj = self.expr(n.value)
            if n.attr in obj.fields:
                return obj.fields[n.attr]
            if obj.ref in _REQUESTS and n.attr in _FIELD_SOURCES:
                return Value(
                    ref="request_field", trace=(self.ev(n, "HTTP request field"),)
                )
            if obj.ref == "url_parts" and n.attr in {
                "path",
                "query",
                "netloc",
                "hostname",
            }:
                return obj
            return (
                Value(ref=obj.ref + "." + n.attr, imported=obj.imported)
                if obj.ref
                else EMPTY
            )
        if isinstance(n, ast.Subscript):
            obj = self.expr(n.value)
            if isinstance(n.slice, ast.Slice):
                end = self.expr(n.slice.upper).literal
                if (
                    isinstance(end, int)
                    and 0 <= end <= len(obj.prefix)
                    and n.slice.step is None
                    and n.slice.lower is None
                ):
                    return constant(obj.prefix[:end])
                return Value(trace=obj.trace, partial=obj.partial)
            key = self.expr(n.slice).literal
            if obj.ref == "mapping":
                return self.mapping_read(obj, key)
            if key is not None and key in obj.fields:
                return obj.fields[key]
            if (
                isinstance(key, int)
                and -len(obj.prefix) <= key < len(obj.prefix)
                and (obj.literal is not None or key >= 0)
            ):
                return constant(obj.prefix[key])
            return Value(trace=obj.trace, partial=obj.partial)
        if isinstance(n, ast.Call):
            return self.call(n)
        if isinstance(n, ast.Await):
            return self.expr(n.value)
        if isinstance(n, ast.NamedExpr):
            value = self.expr(n.value)
            self.assign(n.target, value)
            return value
        if isinstance(n, (ast.Tuple, ast.List, ast.Set)):
            if len(n.elts) > MAX_FIELDS:
                raise Limit("fields")
            return Value(
                ref="sequence", fields={i: self.expr(v) for i, v in enumerate(n.elts)}
            )
        if isinstance(n, ast.Dict):
            if len(n.keys) > MAX_FIELDS:
                raise Limit("fields")
            items: dict[Key, Value] = {}
            for dict_key, item in zip(n.keys, n.values):
                index = self.expr(dict_key).literal
                val = self.expr(item)
                if index is not None:
                    items[index] = val
            return Value(ref="mapping", fields=items)
        if isinstance(n, ast.FormattedValue):
            return self.expr(n.value)
        if isinstance(n, ast.JoinedStr):
            return combine([self.expr(e) for e in n.values])
        if isinstance(n, ast.BinOp):
            return self.binary(self.expr(n.left), n.op, self.expr(n.right))
        if isinstance(n, ast.BoolOp):
            # Preserve the short-circuited value and its pre-RHS bindings.
            stop = isinstance(n.op, ast.Or)
            options: list[Value] = []
            scopes: list[Scope] = []
            for part in n.values:
                value = self.expr(part)
                if part is n.values[-1] or (
                    value.literal is not None and bool(value.literal) == stop
                ):
                    break
                if value.literal is None:
                    self.tick(len(self.env))
                    scopes.append(self.env.copy())
                    options.append(value)
                    if len(options) == 1:
                        self.uncertain += 1
            if options:
                self.uncertain -= 1
                self.merge_scopes([*scopes, self.env])
                for prior in reversed(options):
                    value = self.merge(prior, value)
                if value.trace:
                    value = replace(value, partial=True)
            return value
        if isinstance(n, ast.UnaryOp):
            raw = self.expr(n.operand).literal
            if raw is not None and isinstance(n.op, ast.Not):
                return constant(not raw)
            if isinstance(raw, int) and isinstance(n.op, ast.USub):
                return constant(-raw)
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            return constant(
                compare(n.ops[0], self.expr(n.left), self.expr(n.comparators[0]))
            )
        if isinstance(n, ast.IfExp):
            cond = self.expr(n.test).literal
            if cond is not None:
                return self.expr(n.body if cond else n.orelse)
            return self.merge(self.expr(n.body), self.expr(n.orelse))
        return EMPTY

    def call(self, n: ast.Call) -> Value:
        attr = n.func.attr if isinstance(n.func, ast.Attribute) else ""
        obj = self.expr(n.func.value) if isinstance(n.func, ast.Attribute) else EMPTY
        fn = Value(ref=obj.ref + "." + attr) if attr else self.expr(n.func)
        q = fn.ref
        args = [self.expr(a) for a in n.args]
        kw = {k.arg: self.expr(k.value) for k in n.keywords if k.arg}
        val = args[0] if args else EMPTY
        if fn.function is not None:
            ret = self.invoke(fn.function, args, kw)
            return self.step(ret, n, "Function result")
        if obj.ref in _REQUESTS and attr in {
            "get_json",
            "get_data",
            "json",
            "body",
            "form",
        }:
            return Value(ref="request_field", trace=(self.ev(n, "HTTP request body"),))
        if obj.ref == "request_field" and attr in {
            "get",
            "getlist",
            "get_all",
            "getall",
            "keys",
            "values",
            "items",
        }:
            return replace(obj, ref="")
        if obj.ref == "request_adapter" and re.fullmatch(
            r"get_(form|query|cookie|header|path)_parameter", attr
        ):
            return Value(trace=(self.ev(n, "Request adapter input"),), partial=True)
        if obj.ref == "sequence" and attr in {"pop", "append"}:
            items = dict(obj.fields)
            if attr == "append":
                items[len(items)] = self.step(val, n, "List element")
                self.update(obj, items)
            else:
                i = val.literal if args else -1
                if isinstance(i, int) and -len(items) <= i < len(items):
                    idx = i % len(items)
                    removed = items.pop(idx)
                    self.update(
                        obj,
                        {
                            j: items[k]
                            for j, k in enumerate(
                                sorted(k for k in items if isinstance(k, int))
                            )
                        },
                    )
                    return removed
            return EMPTY
        if obj.ref == "mapping":
            if attr == "clear" and not args and not kw:
                self.update(obj, {})
                return EMPTY
            if attr in {"get", "pop"}:
                lookup = val.literal
                result = self.mapping_read(
                    obj, lookup, args[1] if len(args) > 1 else EMPTY
                )
                if attr == "pop" and lookup is not None:
                    self.delete_key(obj, lookup)
                return result
            if attr == "update":
                changes: dict[Key, Value] = {}
                unknown = val.fields.get(ANY_ENTRY, val)
                if unknown.trace:
                    # A request mapping may replace any one of the old entries.
                    possible = Value(trace=unknown.trace, partial=True)
                    changes.update(dict.fromkeys(obj.fields, possible))
                    changes[ANY_ENTRY] = possible
                if val.ref == "mapping":
                    changes.update(
                        {k: v for k, v in val.fields.items() if v is not ABSENT}
                    )
                changes.update(kw)
                self.update(
                    obj,
                    {
                        **obj.fields,
                        **{
                            k: self.step(v, n, "Mapping update")
                            for k, v in changes.items()
                        },
                    },
                )
                return EMPTY
        if obj.ref == "config" and attr in {"get", "set"} and len(args) >= 2:
            section, key = args[0].literal, args[1].literal
            if isinstance(section, str) and isinstance(key, str):
                pair = (section, key.lower())
                if attr == "get":
                    return obj.fields.get(pair, EMPTY)
                if len(args) > 2:
                    self.update(
                        obj,
                        {
                            **obj.fields,
                            pair: self.step(args[2], n, "Configuration field"),
                        },
                    )
            return EMPTY
        if q in {
            "requests.Session",
            "requests.session",
            "httpx.Client",
            "httpx.AsyncClient",
        }:
            return Value(ref=q.partition(".")[0])
        if attr == "cursor":
            return Value(ref="db_cursor")
        if q == "configparser.ConfigParser":
            return Value(ref="config")
        if q in {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"}:
            return replace(combine(args), ref="path")
        if obj.ref == "path":
            if attr in {"joinpath", "resolve", "absolute", "expanduser"}:
                return replace(
                    combine([obj, *args]), ref="path", resolved=attr == "resolve"
                )
            if attr in {
                "exists",
                "is_file",
                "is_dir",
                "read_bytes",
                "read_text",
                "write_bytes",
                "write_text",
                "unlink",
                "open",
            }:
                self.emit("PATH", n, obj)
        if q == "os.path.join":
            return combine(args)
        if q in _FILE_APIS:
            self.emit("PATH", n, kw.get("file", kw.get("path", val)))
        elif q in {
            "os.system",
            "os.popen",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
        }:
            self.emit("COMMAND", n, kw.get("command", kw.get("cmd", val)))
        elif q in _SUBPROCESS:
            command = kw.get("args", val)
            program = command.fields.get(0, EMPTY)
            flag = command.fields.get(1, EMPTY)
            if kw.get("shell", EMPTY).literal is True:
                self.emit(
                    "COMMAND", n, program if command.ref == "sequence" else command
                )
            elif (interpreter(program) or program.ref == "shell") and flag.literal in {
                "-c",
                "/c",
                "/C",
                "-Command",
            }:
                self.emit("COMMAND", n, command.fields.get(2, EMPTY))
            elif program.trace or command.trace:
                self.emit("COMMAND", n, program if program.trace else command)
        elif attr in {"execute", "executemany", "executescript"}:
            sql = kw.get("sql", kw.get("query", val))
            receiver = n.func.value if isinstance(n.func, ast.Attribute) else None
            if (
                obj.ref == "db_cursor"
                or isinstance(receiver, ast.Name)
                and receiver.id.lower()
                in {
                    "db",
                    "cursor",
                    "cur",
                    "con",
                    "conn",
                    "connection",
                    "session",
                    "database",
                }
                or re.match(
                    r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH)\b",
                    sql.prefix,
                    re.IGNORECASE,
                )
            ):
                self.emit("SQL", n, sql)
        elif q in {
            "exec",
            "builtins.exec",
            "compile",
            "builtins.compile",
            "eval",
            "builtins.eval",
        }:
            program = kw.get("source", val)
            if not (
                n.args
                and isinstance(n.args[0], ast.Name)
                and "source" not in kw
                and literal_only(program)
            ):
                self.emit("EVAL" if q.endswith("eval") else "CODE", n, program)
        elif (
            q in _HTTP
            or q == "urllib.request.urlopen"
            or q in {"requests.request", "httpx.request"}
        ):
            url = kw.get(
                "url", args[1] if q.endswith(".request") and len(args) > 1 else val
            )
            if not re.match(
                r"^https?://[\w.-]+(?::[0-9]+)?[/?#]", url.prefix, re.IGNORECASE
            ):
                self.emit("SSRF", n, url)
        elif q in {
            "pickle.loads",
            "pickle.load",
            "dill.loads",
            "yaml.unsafe_load",
            "yaml.load",
        }:
            loader = kw.get("Loader", args[1] if len(args) > 1 else EMPTY)
            if q != "yaml.load" or loader.ref in {
                "yaml.Loader",
                "yaml.UnsafeLoader",
                "yaml.CLoader",
                "yaml.CUnsafeLoader",
            }:
                self.emit("DESERIALIZATION", n, kw.get("stream", kw.get("data", val)))
        if q in _TRANSFORMS:
            return replace(
                val,
                delimiters=frozenset(),
                ref="url_parts"
                if q in {"urllib.parse.urlparse", "urllib.parse.urlsplit"}
                else "",
                prefix="",
            )
        if attr in {
            "strip",
            "lstrip",
            "rstrip",
            "decode",
            "encode",
            "lower",
            "upper",
            "split",
            "splitlines",
        }:
            return Value(trace=obj.trace, partial=obj.partial)
        if attr == "replace":
            return substituted(obj, args, kw)
        if attr == "format":
            return formatted(obj, args, kw)
        if val.ref in _REQUESTS:
            return Value(ref="request_adapter")
        if q in {"dict", "types.SimpleNamespace"}:
            if len(kw) > MAX_FIELDS:
                raise Limit("fields")
            return Value(
                ref="mapping" if q == "dict" else "namespace",
                fields={key: item for key, item in kw.items()},
            )
        if (obj.imported or fn.imported) and not n.args and not n.keywords:
            return Value(constructed=True)
        if (
            obj.constructed
            and attr
            and len(args) == 1
            and not n.keywords
            and val.trace
            and not any(ev.indicator == _EXTERNAL_RESULT for ev in val.trace)
        ):
            # The callee is unavailable. Model at most one uncertain return
            # edge and require a subsequent, independently recognized sink.
            if len(val.trace) >= MAX_TRACE:
                raise Limit("trace")
            return Value(
                trace=(*val.trace, self.ev(n, _EXTERNAL_RESULT)),
                partial=True,
            )
        return Value()

    def invoke(
        self, fn: Function, args: list[Value], kw: dict[str, Value], root: bool = False
    ) -> Value:
        if fn in self.stack or len(self.stack) >= MAX_CALL_DEPTH:
            raise Limit("call depth")
        before, returns = self.env, self.returns
        self.tick(len(self.globals))
        self.env = self.globals.copy()
        self.returns = []
        self.stack.append(fn)
        params = [*fn.args.posonlyargs, *fn.args.args]
        for i, arg in enumerate([*params, *fn.args.kwonlyargs]):
            value = (
                args[i] if i < len(params) and i < len(args) else kw.get(arg.arg, EMPTY)
            )
            if value.delimiters:
                value = replace(value, delimiters=frozenset())
            if (
                root
                and arg.arg == "request"
                and (
                    arg.annotation is None
                    or isinstance(arg.annotation, ast.Name)
                    and arg.annotation.id.endswith("Request")
                    or isinstance(arg.annotation, ast.Attribute)
                    and arg.annotation.attr.endswith("Request")
                )
            ):
                value = Value(ref="flask.request")
            self.env[arg.arg] = self.step(value, fn, "Function parameter")
            if len(self.env) > MAX_LOCALS:
                raise Limit("locals")
        self.block(fn.body)
        returned = self.returns
        self.env, self.returns = before, returns
        self.stack.pop()
        return (
            first(returned) if len(returned) > 1 else returned[0] if returned else EMPTY
        )

    def branch(self, blocks: list[list[ast.stmt]]) -> bool:
        paths = []
        before = self.env.copy()
        for stmts in blocks:
            self.tick(len(before))
            self.env = before.copy()
            if not self.block(stmts):
                paths.append(self.env)
        self.env = before
        return self.merge_scopes(paths)

    def merge_scopes(self, paths: list[Scope]) -> bool:
        if not paths:
            return True
        merged = paths[0].copy()
        for rest in paths[1:]:
            self.tick(len(merged) + len(rest))
            merged = {
                key: self.merge(merged.get(key, EMPTY), rest.get(key, EMPTY))
                for key in merged.keys() | rest.keys()
            }
        if len(merged) > MAX_LOCALS:
            raise Limit("locals")
        self.env = merged
        return False

    def guard(self, n: ast.If) -> None:
        # Evidence of filtering does not prove full validation. Keep findings
        # on all but bounded constant choices or established containment.
        test = n.test
        for name, delimiter, fact in literal_constraints(test):
            self.tick()
            current = self.env.get(name, EMPTY)
            if current.trace:
                self.env[name] = replace(
                    current, delimiters=current.delimiters | {(delimiter, fact)}
                )
        for part in ast.walk(test):
            self.tick()
            if not (
                isinstance(part, ast.Compare)
                or isinstance(part, ast.Call)
                and isinstance(part.func, ast.Attribute)
                and part.func.attr in {"startswith", "endswith"}
            ):
                continue
            for candidate in ast.walk(part):
                self.tick()
                if not isinstance(candidate, ast.Name):
                    continue
                value = self.env.get(candidate.id, EMPTY)
                if value.trace:
                    self.env[candidate.id] = self.step(
                        replace(value, partial=True),
                        n,
                        "Guard present; validation incomplete",
                    )
        if (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and len(test.ops) == 1
        ):
            rhs = test.comparators[0]
            if (
                isinstance(test.ops[0], ast.NotIn)
                and isinstance(rhs, (ast.List, ast.Set, ast.Tuple))
                and all(isinstance(c, ast.Constant) for c in rhs.elts)
            ):
                self.env[test.left.id] = EMPTY
        if (
            isinstance(test, ast.UnaryOp)
            and isinstance(test.op, ast.Not)
            and isinstance(test.operand, ast.Call)
        ):
            call = test.operand
            if (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.attr == "is_relative_to"
                and len(call.args) == 1
            ):
                path = call.func.value.id
                if (
                    self.env.get(path, EMPTY).resolved
                    and isinstance(call.args[0], ast.Name)
                    and self.env.get(call.args[0].id, EMPTY).resolved
                    and not self.env[call.args[0].id].trace
                ):
                    self.env[path] = Value(ref="path")

    def block(self, stmts: list[ast.stmt]) -> bool:
        for s in stmts:
            self.tick()
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                for alias in s.names:
                    prefix = (
                        ((s.module or "") + ".")
                        if isinstance(s, ast.ImportFrom)
                        else ""
                    )
                    key = alias.asname or alias.name.partition(".")[0]
                    self.env[key] = Value(
                        ref=prefix + (alias.name if alias.asname else key),
                        imported=True,
                    )
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.env[s.name] = Value(function=s)
            elif isinstance(s, ast.Assign):
                val = self.expr(s.value)
                for target in s.targets:
                    self.assign(target, val)
            elif isinstance(s, ast.Delete):
                for target in s.targets:
                    if isinstance(target, ast.Name):
                        self.env.pop(target.id, None)
                    elif isinstance(target, ast.Subscript):
                        obj = self.expr(target.value)
                        removed = self.expr(target.slice).literal
                        if obj.ref == "mapping" and removed is not None:
                            self.delete_key(obj, removed)
            elif isinstance(s, ast.AnnAssign):
                self.assign(s.target, self.expr(s.value))
            elif isinstance(s, ast.AugAssign):
                self.assign(
                    s.target, self.binary(self.expr(s.target), s.op, self.expr(s.value))
                )
            elif isinstance(s, ast.Expr):
                self.expr(s.value)
            elif isinstance(s, ast.Return):
                self.returns.append(self.step(self.expr(s.value), s, "Return"))
                return True
            elif isinstance(s, (ast.Break, ast.Continue)):
                if self.loop_exits:
                    self.tick(len(self.env))
                    breaks, continues = self.loop_exits[-1]
                    (breaks if isinstance(s, ast.Break) else continues).append(
                        self.env.copy()
                    )
                return True
            elif isinstance(s, ast.Raise):
                return True
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                for item in s.items:
                    v = self.expr(item.context_expr)
                    if item.optional_vars:
                        self.assign(item.optional_vars, v)
                if self.block(s.body):
                    return True
            elif isinstance(s, ast.If):
                cond = self.expr(s.test).literal
                if cond is not None:
                    if self.block(s.body if cond else s.orelse):
                        return True
                elif self.branch([s.body, s.orelse]):
                    return True
                elif (
                    s.body
                    and isinstance(s.body[-1], (ast.Return, ast.Raise))
                    and not s.orelse
                ):
                    self.guard(s)
            elif isinstance(s, ast.While):
                cond = self.expr(s.test).literal
                if cond is not None and not cond:
                    if self.block(s.orelse):
                        return True
                    continue
                self.tick(len(self.env))
                before = self.env.copy()
                self.loop_exits.append(([], []))
                self.uncertain += 1
                ended = self.block(s.body)
                exits, continues = self.loop_exits.pop()
                normal = [before] if cond is None else []
                if not isinstance(s.test, ast.Constant):
                    normal.extend(continues)
                    if not ended:
                        normal.append(self.env)
                if (
                    normal
                    and not self.merge_scopes(normal)
                    and not self.block(s.orelse)
                ):
                    exits.append(self.env)
                self.uncertain -= 1
                if self.merge_scopes(exits):
                    return True
            elif isinstance(s, (ast.For, ast.AsyncFor)):
                it = self.expr(s.iter)
                self.assign(
                    s.target, it if it.trace else first(list(it.fields.values()))
                )
                # One representative iteration and the zero-iteration path.
                # A break inside a nested if can pass data to a subsequent sink.
                self.loop_exits.append(([], []))
                self.branch([s.body, []])
                exits, continues = self.loop_exits.pop()
                self.merge_scopes([self.env, *continues])
                self.block(s.orelse)
                self.merge_scopes([self.env, *exits])
            elif isinstance(s, ast.Match):
                matched = self.expr(s.subject).literal
                choices = []
                for case in s.cases:
                    pattern = case.pattern
                    wildcard = (
                        isinstance(pattern, ast.MatchAs) and pattern.pattern is None
                    )
                    if (
                        matched is None
                        or wildcard
                        or any(
                            isinstance(part, ast.Constant) and part.value == matched
                            for part in ast.walk(pattern)
                        )
                    ):
                        choices.append(case.body)
                        if matched is not None or wildcard:
                            break
                if choices and self.branch(choices):
                    return True
            elif isinstance(s, ast.Try):
                ended = self.block(s.body)
                for handler in s.handlers:
                    self.branch([handler.body, []])
                if not ended:
                    self.block(s.orelse)
                if self.block(s.finalbody) or (ended and not s.handlers):
                    return True
            if len(self.env) > MAX_LOCALS:
                raise Limit("locals")
        return False

    def run(self, tree: ast.Module) -> None:
        self.block(tree.body)
        self.globals = self.env
        for node in ast.walk(tree):
            self.tick()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.invoke(node, [], {}, True)


def inspect_python(name: str, source: str, tree: ast.Module, report: Report) -> None:
    """Inspect parsed Python once. No imported objects or untrusted code are run."""
    if not re.search(r"\b(?:request|flask|bottle|quart)\b", source):
        return
    stats = report.metadata.setdefault(
        "python_web_flow",
        {
            "version": RULE_VERSION,
            "files": 0,
            "findings": 0,
            "incomplete": 0,
            "budget_gaps": [],
        },
    )
    if not isinstance(stats, dict):
        raise TypeError("invalid web flow counters")
    stats["files"] += 1
    analyzer = Analyzer(name, source, report, MAX_REPORT_HITS - stats["findings"])
    try:
        analyzer.run(tree)
    except (Limit, RecursionError) as exc:
        if stats["incomplete"] == 0:
            report.checks.append(
                Check(
                    name="python_web_flow",
                    status="FAILED",
                    failure_kind="RESOURCE_LIMIT_EXCEEDED",
                    failure_reason="Python web flow exhausted a file or report analysis budget.",
                )
            )
        stats["incomplete"] += 1
        if len(stats["budget_gaps"]) < 100:
            stats["budget_gaps"].append(
                {
                    "file": name,
                    "reason": "recursion"
                    if isinstance(exc, RecursionError)
                    else str(exc),
                }
            )
    stats["findings"] += len(analyzer.seen)
