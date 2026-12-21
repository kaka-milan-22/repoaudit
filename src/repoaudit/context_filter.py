"""Refine selected Semgrep signals at their exact source position, without executing inputs."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from tree_sitter import Node

from .language_ir import child, parser
from .models import Finding, Report

RULE_VERSION = "0.3.1-context-1"
RULE_SOURCE = "RepoAudit/src/repoaudit/context_filter.py"

_HTTP = "go_injection_rule-ssrf"
_SQL = "go_sql_rule-concat-sqli"
_PICKLE = "stelnyx.py.security.unsafe-pickle-load"
_YAML = "stelnyx.py.security.unsafe-yaml-load"
_RULES = {
    p + r: r
    for p in ("semgrep/", "semgrep/policy.")
    for r in (_HTTP, _SQL, _PICKLE, _YAML)
}
_MAX_FILE = 128 << 10
_MAX_BYTES = 8 << 20
_MAX_NODES = 8192
_MAX_FILES = 1024
_MAX_SIGNALS = 4096
_MAX_DEPTH = 48
_MAX_FACTS = 256


class _Retain(Enum):
    HOST_SUFFIX = "INITIAL_HOST_SUFFIX_ONLY"


_Proofs = dict[tuple[int, int, str], str | _Retain]


class _OverBudget(Exception):
    pass


# Only exact immutable scalar values may establish an input constraint. _FIXED
# denotes a finite union of constants, never a concrete branch selector.
_FIXED = object()
_B64 = object()


def _fixed(v: object) -> bool:
    return type(v) in (str, bytes, int, bool) or v is _FIXED


def _math(a: object, op: str, b: object) -> object:
    if type(a) is int and type(b) is int and max(abs(a), abs(b)) < 2**30:
        return {
            "+": a + b,
            "-": a - b,
            "*": a * b,
            ">": a > b,
            "<": a < b,
            "==": a == b,
        }.get(op)
    return None


def _py_value(n: ast.expr, state: dict[str, object]) -> object:
    if isinstance(n, ast.Constant) and _fixed(n.value):
        return n.value
    if isinstance(n, ast.Name):
        return state.get(n.id)
    if isinstance(n, ast.Subscript):
        base = _py_value(n.value, state)
        key = _py_value(n.slice, state)
        if isinstance(base, dict) and type(key) is str:
            return base.get(key)
        if isinstance(base, (list, str)) and type(key) is int and 0 <= key < len(base):
            return base[key]
    if isinstance(n, ast.BinOp):
        a, b = _py_value(n.left, state), _py_value(n.right, state)
        if isinstance(n.op, ast.Add) and isinstance(a, str) and isinstance(b, str):
            return a + b if len(a) + len(b) <= 4096 else _FIXED
        return _math(
            a, {ast.Add: "+", ast.Sub: "-", ast.Mult: "*"}.get(type(n.op), ""), b
        )
    if isinstance(n, ast.Compare) and len(n.ops) == 1:
        return _math(
            _py_value(n.left, state),
            {ast.Gt: ">", ast.Lt: "<", ast.Eq: "=="}.get(type(n.ops[0]), ""),
            _py_value(n.comparators[0], state),
        )
    if isinstance(n, ast.IfExp):
        cond = _py_value(n.test, state)
        if isinstance(cond, bool):
            return _py_value(n.body if cond else n.orelse, state)
        if _fixed(_py_value(n.body, state)) and _fixed(_py_value(n.orelse, state)):
            return _FIXED
    return None


def _py_input(arg: ast.expr, state: dict[str, object]) -> bool:
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and isinstance(arg.func.value, ast.Name)
        and state.get(arg.func.value.id) is _B64
        and arg.func.attr in {"urlsafe_b64decode", "b64decode"}
        and len(arg.args) == 1
        and not arg.keywords
    ):
        arg = arg.args[0]
    if any(isinstance(n, ast.Call) for n in ast.walk(arg)):
        return False
    value = _py_value(arg, state)
    return isinstance(value, (str, bytes)) or value is _FIXED


def _py_step(stmt: ast.stmt, state: dict[str, object], proofs: _Proofs) -> None:
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            state[alias.asname or alias.name.split(".")[0]] = (
                _B64 if alias.name == "base64" else None
            )
        return
    if isinstance(stmt, ast.Try):
        _py_block(stmt.body, state.copy(), proofs)
        state.clear()
        return
    if isinstance(stmt, ast.If):
        test = _py_value(stmt.test, state)
        # Do not carry mutable aliases across unknown branch effects.
        common = {k: v for k, v in state.items() if _fixed(v)}
        paths = []
        for arm, body in ((True, stmt.body), (False, stmt.orelse)):
            if not isinstance(test, bool) or test == arm:
                paths.append(_py_block(body, common.copy(), proofs))
        state.clear()
        if len(paths) == 1:
            state.update(paths[0])
        else:
            for name, v in paths[0].items():
                other = paths[1].get(name)
                if _fixed(v) and _fixed(other):
                    state[name] = v if type(v) is type(other) and v == other else _FIXED
        return
    if isinstance(stmt, ast.Match):
        value = _py_value(stmt.subject, state)
        if type(value) is str:
            for case in stmt.cases:
                if case.guard is not None:
                    break
                pat = case.pattern
                choices = pat.patterns if isinstance(pat, ast.MatchOr) else [pat]
                if not all(
                    isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant)
                    for p in choices
                ):
                    break
                if any(
                    isinstance(p, ast.MatchValue) and _py_value(p.value, state) == value
                    for p in choices
                ):
                    _py_block(case.body, state, proofs)
                    return
        state.clear()
        return
    if isinstance(stmt, (ast.Assign, ast.Expr, ast.Return)):
        call = stmt.value
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
        ):
            name = call.func.value.id
            method = call.func.attr
            if call.args and _py_input(call.args[0], state):
                if name in {"pickle", "_pickle"} and method == "loads":
                    proofs[call.lineno, call.col_offset, _PICKLE] = "FIXED_PICKLE_INPUT"
                if name == "yaml" and method == "load":
                    proofs[call.lineno, call.col_offset, _YAML] = "FIXED_YAML_INPUT"
            seq = state.get(name)
            if (
                isinstance(stmt, ast.Expr)
                and isinstance(seq, list)
                and len(call.args) == 1
                and not call.keywords
                and isinstance(call.args[0], (ast.Name, ast.Constant))
            ):
                item = _py_value(call.args[0], state)
                if isinstance(item, (list, dict)):
                    state.clear()
                    return
                if method == "append" and len(seq) < 128:
                    seq.append(item if _fixed(item) else None)
                    return
                if method == "pop" and type(item) is int and 0 <= item < len(seq):
                    seq.pop(item)
                    return
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target = stmt.targets[0]
        if any(isinstance(v, ast.Call) for v in ast.walk(stmt.value)):
            _drop_mutable(state)
        value = _py_value(stmt.value, state)
        if isinstance(target, ast.Name):
            if isinstance(stmt.value, ast.Dict) and not stmt.value.keys:
                state[target.id] = {}
                return
            if isinstance(stmt.value, ast.List) and not stmt.value.elts:
                state[target.id] = []
                return
            if _fixed(value):
                state[target.id] = value
                return
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            obj = state.get(target.value.id)
            key = _py_value(target.slice, state)
            if (
                isinstance(obj, dict)
                and type(key) is str
                and len(obj) < 128
                and isinstance(stmt.value, (ast.Name, ast.Constant))
                and not isinstance(value, (list, dict))
            ):
                obj[key] = value if _fixed(value) else None
                return
        if isinstance(target, ast.Name):
            if (
                isinstance(stmt.value, ast.Subscript)
                and isinstance(stmt.value.value, ast.Name)
                and isinstance(state.get(stmt.value.value.id), (dict, list))
                and isinstance(stmt.value.slice, ast.Constant)
            ):
                state.pop(target.id, None)
                return
            state.pop(target.id, None)
            _drop_mutable(state)
            return
        if isinstance(target, ast.Attribute):
            while isinstance(target, ast.Attribute):
                target = target.value
            if (
                isinstance(target, ast.Name)
                and state.get(target.id) is None
                and isinstance(stmt.value, ast.Constant)
            ):
                return
    if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
        name = stmt.target.id
        if (
            isinstance(stmt.op, ast.Add)
            and isinstance(state.get(name), str)
            and isinstance(stmt.value, ast.Constant)
            and type(stmt.value.value) is str
        ):
            state[name] = _FIXED
        else:
            state.pop(name, None)
            _drop_mutable(state)
        return
    state.clear()


def _drop_mutable(state: dict[str, object]) -> None:
    for name in list(state):
        if not _fixed(state[name]):
            del state[name]


def _py_block(
    body: list[ast.stmt], state: dict[str, object], proofs: _Proofs
) -> dict[str, object]:
    for stmt in body:
        if len(state) > _MAX_FACTS:
            raise _OverBudget
        if any(isinstance(x, ast.NamedExpr) for x in ast.walk(stmt)):
            state.clear()
            continue
        _py_step(stmt, state, proofs)
    return state


def _python(text: str) -> _Proofs:
    root = ast.parse(text)
    stack: list[tuple[ast.AST, int]] = [(root, 0)]
    count = 0
    proofs: _Proofs = {}
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > _MAX_NODES or depth > _MAX_DEPTH:
            raise _OverBudget
        stack.extend((x, depth + 1) for x in ast.iter_child_nodes(node))
        if isinstance(node, (ast.Nonlocal, ast.Global)):
            return {}
    for node in ast.walk(root):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            _py_block(node.body, {}, proofs)
    return proofs


# Go facts are local to one straight-line block. Unmodelled control flow,
# pointer escapes and mutable aliases must not carry authorization forward.
@dataclass(frozen=True)
class _Fact:
    kind: str
    source: str = ""


_ALLOW = _Fact("allow")
_FINITE = _Fact("finite")
_NUMBER = _Fact("number")
_SLASH = _Fact("slash")
_ORIGIN = _Fact("origin")
_HOST = _Fact("host")
_SUFFIX = _Fact("suffix")
_CHECKED_IP = _Fact("checked-ip")
_ADDRESSES = _Fact("addresses")
_CHECKED_ADDRESSES = _Fact("checked-addresses")
_BUILTIN = _Fact("builtin")
_PACKAGE = _Fact("package")
_MAP = _Fact("map")
_LOOKUP = _Fact("lookup")
_SQL_TEXT = _Fact("sql")
_GO_PACKAGES = {
    "fmt": "fmt",
    "url": "net/url",
    "strings": "strings",
    "http": "net/http",
    "strconv": "strconv",
    "net": "net",
}
_ORIGIN_RE = re.compile(r"https?://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:[/?#]|$)")


def _text(n: Node | None) -> str:
    return (n.text or b"").decode() if n else ""


def _literal(n: Node | None) -> str | None:
    if not n or n.type not in {"interpreted_string_literal", "raw_string_literal"}:
        return None
    token = _text(n)
    if "\\" in token or "\r" in token:
        return None
    return token[1:-1]


def _kids(n: Node | None) -> list[Node]:
    return [k for k in n.named_children if k.type != "comment"] if n else []


def _body(block: Node | None) -> list[Node]:
    nodes = _kids(block)
    return (
        _kids(nodes[0])
        if len(nodes) == 1 and nodes[0].type == "statement_list"
        else nodes
    )


def _args(n: Node) -> list[Node]:
    return _kids(child(n, "arguments"))


def _op(n: Node) -> str:
    return _text(child(n, "operator"))


def _go_map(n: Node) -> object:
    typ = _text(child(n, "type"))
    if typ not in {"map[string]string", "map[string]bool"}:
        return None
    values = _kids(child(n, "body"))
    if not values:
        return None
    for pair in values:
        keys = _kids(child(pair, "key"))
        vals = _kids(child(pair, "value"))
        if len(keys) != 1 or len(vals) != 1 or _literal(keys[0]) is None:
            return None
        if typ.endswith("bool"):
            if vals[0].type not in {"true", "false"}:
                return None
        elif _literal(vals[0]) is None:
            return None
    return _ALLOW if typ.endswith("bool") else _MAP


def _sql_restricted(v: object) -> bool:
    return isinstance(v, str) or v in (_FINITE, _SQL_TEXT)


def _string_field(expr: Node, state: dict[str, object]) -> str | None:
    """Only direct string fields of a fresh local struct, never promoted fields."""
    if expr.type == "selector_expression":
        name = _text(child(expr, "operand"))
        fields = state.get(name)
        field = _text(child(expr, "field"))
        if isinstance(fields, frozenset) and field in fields:
            return name + "." + field
    return None


def _go_value(n: Node | None, state: dict[str, object]) -> object:
    if n is None:
        return None
    if n.type == "identifier":
        return state.get(_text(n))
    if field := _string_field(n, state):
        return state.get(field)
    if n.type == "int_literal" and re.fullmatch("[1-9][0-9]{0,8}|0", _text(n)):
        return int(_text(n))
    if n.type == "composite_literal":
        return state.get("struct:" + _text(child(n, "type"))) or _go_map(n)
    if n.type == "index_expression":
        obj = _text(child(n, "operand"))
        if state.get(obj) in (_MAP, _CHECKED_ADDRESSES):
            return _FINITE
        if state.get(obj) == _LOOKUP:
            key = _literal(child(n, "index"))
            if key is not None:
                return state.get(obj + "[" + key + "]", "")
    if n.type == "binary_expression":
        a = _go_value(child(n, "left"), state)
        b = _go_value(child(n, "right"), state)
        if _op(n) == "+":
            if isinstance(a, str) and isinstance(b, str):
                if len(a) + len(b) > 4096:
                    raise _OverBudget
                return a + b
            if a == _ORIGIN or (
                isinstance(a, str)
                and (prefix := _ORIGIN_RE.match(a))
                and (prefix[0][-1] in "/?#" or b == _SLASH)
            ):
                return _ORIGIN
            if (isinstance(a, str) or a == _FINITE) and (
                isinstance(b, str) or b == _FINITE
            ):
                return _FINITE
            if _sql_restricted(a) and _sql_restricted(b):
                return _SQL_TEXT
        return _math(a, _op(n), b)
    if n.type == "call_expression":
        fn = _text(child(n, "function"))
        args = _args(n)
        if not args:
            return None
        first = _go_value(args[0], state)
        if fn == "len" and state.get("len") == _BUILTIN:
            return len(first.encode()) if isinstance(first, str) else _NUMBER
        if (
            fn == "make"
            and state.get("make") == _BUILTIN
            and _text(args[0]) == "map[string]string"
        ):
            return _LOOKUP
        package = fn.partition(".")[0]
        if state.get(package) != _PACKAGE:
            return None
        if fn == "net.LookupHost" and len(args) == 1:
            return _ADDRESSES
        if fn == "net.ParseIP" and len(args) == 1:
            parsed = _hostname_source(args[0], state)
            if parsed is not None:
                return _Fact("ip", parsed.source)
        if fn == "strconv.Itoa":
            return _SQL_TEXT
        if fn in {"strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint"}:
            return _NUMBER
        if fn == "fmt.Sprintf" and isinstance(first, str):
            if (prefix := _ORIGIN_RE.match(first)) and prefix[0][-1] in "/?#":
                return _ORIGIN
            values = [_go_value(k, state) for k in args[1:]]
            if all(type(v) in (str, int) or v == _FINITE for v in values):
                return _SQL_TEXT
            # Only decimal interpolation preserves the numeric constraint.
            # For example, %c can turn an integer into an arbitrary character.
            fmt = first.replace("%%", "")
            if (
                fmt.count("%d") == len(values)
                and "%" not in fmt.replace("%d", "")
                and all(type(v) is int or v == _NUMBER for v in values)
            ):
                return _SQL_TEXT
    return _literal(n)


def _reject_terms(condition: Node) -> list[Node]:
    if condition.type == "binary_expression" and _op(condition) == "||":
        return [part for term in _kids(condition) for part in _reject_terms(term)]
    return [condition]


def _hostname_source(expr: Node, state: dict[str, object]) -> _Fact | None:
    if expr.type != "call_expression" or _args(expr):
        return None
    fn = child(expr, "function")
    if not fn or _text(child(fn, "field")) != "Hostname":
        return None
    value = state.get(_text(child(fn, "operand")))
    return (
        value
        if isinstance(value, _Fact) and value.kind in {"parsed", "suffix-url"}
        else None
    )


def _guard(term: Node, state: dict[str, object]) -> None:
    # On the surviving path every disjunct of a terminating rejection is false.
    operand = child(term, "operand")
    parsed = None
    suffix_only = False
    if operand and term.type == "unary_expression" and _op(term) == "!":
        if (
            operand.type == "index_expression"
            and state.get(_text(child(operand, "operand"))) == _ALLOW
        ):
            idx = child(operand, "index")
            if idx and idx.type == "identifier" and _text(idx) in state:
                state[_text(idx)] = _FINITE
                return
            parsed = idx
        elif (
            _text(child(operand, "function")) == "strings.HasSuffix"
            and state.get("strings") == _PACKAGE
            and len(_args(operand)) == 2
        ):
            # A suffix can be shared by unrelated owners. Record the reason for
            # retaining the finding, never grant a host constraint on that basis.
            parsed = _args(operand)[0]
            suffix_only = True
    elif (
        term.type == "binary_expression"
        and _op(term) == "!="
        and _literal(child(term, "right"))
    ):
        parsed = child(term, "left")
    if parsed and (value := _hostname_source(parsed, state)):
        fn = child(parsed, "function")
        if fn:
            state[_text(child(fn, "operand"))] = _Fact(
                "suffix-url" if suffix_only else "checked-url", value.source
            )
            if not suffix_only or state.get(value.source) is None:
                state[value.source] = _SUFFIX if suffix_only else _HOST


def _ip_rejection(terms: list[Node], state: dict[str, object]) -> None:
    checks: dict[str, set[str]] = defaultdict(set)
    for term in terms:
        if _op(term) == "==" and _text(child(term, "right")) == "nil":
            name = _text(child(term, "left"))
            ip = state.get(name)
            if isinstance(ip, _Fact) and ip.kind == "ip":
                state[name] = _Fact("literal-ip", ip.source)
        if (
            term.type == "call_expression"
            and not _args(term)
            and (fn := child(term, "function"))
        ):
            checks[_text(child(fn, "operand"))].add(_text(child(fn, "field")))
    for name, methods in checks.items():
        ip = state.get(name)
        if (
            isinstance(ip, _Fact)
            and ip.kind == "literal-ip"
            and methods >= {"IsLoopback", "IsPrivate", "IsLinkLocalUnicast"}
        ):
            state[ip.source] = _CHECKED_IP


def _go_if(stmt: Node, state: dict[str, object]) -> None:
    cond = child(stmt, "condition")
    body = _body(child(stmt, "consequence"))
    if cond is None or not body or child(stmt, "alternative", "initializer"):
        state.clear()
        return
    if body[-1].type == "return_statement" and all(
        t.type == "expression_statement" for t in body[:-1]
    ):
        terms = _reject_terms(cond)
        for term in terms:
            _guard(term, state)
        _ip_rejection(terms, state)
        return
    if (
        len(body) == 1
        and body[0].type == "assignment_statement"
        and _op(body[0]) == "="
    ):
        lhs = _kids(child(body[0], "left"))
        rhs = _kids(child(body[0], "right"))
        if len(lhs) == len(rhs) == 1 and lhs[0].type == "identifier":
            name = _text(lhs[0])
            val = _go_value(rhs[0], state)
            if name not in state:
                state.clear()
                return
            _unbind_dependents(name, state)
            if _go_value(cond, state) is True and isinstance(val, str):
                state[name] = val
                return
            alternative = state.copy()
            _guard(cond, alternative)
            previous = alternative.get(name)
            if _sql_restricted(previous) and isinstance(val, str):
                state[name] = (
                    _FINITE
                    if isinstance(previous, str) or previous == _FINITE
                    else _SQL_TEXT
                )
                return
            operand = child(cond, "operand")
            if (
                operand
                and _op(cond) == "!"
                and state.get("strings") == _PACKAGE
                and _text(child(operand, "function")) == "strings.HasPrefix"
                and [_text(x) for x in _args(operand)] == [name, '"/"']
                and _op(rhs[0]) == "+"
                and _literal(child(rhs[0], "left")) == "/"
            ):
                state[name] = _SLASH
                return
    state.clear()


def _go_check(call: Node, state: dict[str, object], proofs: _Proofs) -> None:
    fn = _text(child(call, "function"))
    args = _args(call)
    row, col = call.start_point
    method = fn.rpartition(".")[2]
    if "." in fn and re.fullmatch(r"(?:Query(?:Row)?|Exec)(?:Context)?", method):
        index = int(method.endswith("Context"))
        if len(args) > index:
            query = _go_value(args[index], state)
            if _sql_restricted(query):
                reason = "CONSTRAINED_SQL_TEXT"
                if isinstance(query, str):
                    reason = "FIXED_SQL_TEXT"
                elif query == _FINITE:
                    reason = "FINITE_SQL_TEXT"
                proofs[row + 1, col, _SQL] = reason
    elif (
        re.fullmatch(
            r"http\.(?:DefaultClient\.)?(?:Get|Head|Post|PostForm|NewRequest(?:WithContext)?)",
            fn,
        )
        and state.get("http") == _PACKAGE
    ):
        index = {"NewRequest": 1, "NewRequestWithContext": 2}.get(method, 0)
        if len(args) <= index:
            return
        arg = args[index]
        v = _go_value(arg, state)
        if (
            arg.type == "call_expression"
            and not _args(arg)
            and (selector := child(arg, "function"))
            and _text(child(selector, "field")) == "String"
        ):
            receiver = state.get(_text(child(selector, "operand")))
            if isinstance(receiver, _Fact):
                v = {"checked-url": _HOST, "suffix-url": _SUFFIX}.get(receiver.kind)
        if isinstance(v, str):
            reason = "FIXED_REQUEST_TARGET"
        elif v == _ORIGIN:
            reason = "FIXED_URL_AUTHORITY"
        elif v == _FINITE:
            reason = "FINITE_TARGETS"
        elif v == _CHECKED_IP:
            reason = "FILTERED_LITERAL_IP"
        elif v == _HOST:
            reason = "INITIAL_HOST_MATCH"
        elif v == _SUFFIX:
            proofs[row + 1, col, _HTTP] = _Retain.HOST_SUFFIX
            return
        else:
            return
        proofs[row + 1, col, _HTTP] = reason


def _unbind_dependents(name: str, state: dict[str, object]) -> None:
    for key, fact in list(state.items()):
        if (
            key.startswith((name + "[", name + "."))
            or isinstance(fact, _Fact)
            and fact.source == name
        ):
            del state[key]


def _assign(stmt: Node, state: dict[str, object]) -> None:
    lhs = _kids(child(stmt, "left"))
    rhs = _kids(child(stmt, "right"))
    if (
        len(rhs) != 1
        or not lhs
        or (stmt.type == "assignment_statement" and _op(stmt) != "=")
    ):
        state.clear()
        return
    left = lhs[0]
    val = rhs[0]
    if len(lhs) == 1 and (field := _string_field(left, state)):
        state[field] = _literal(val)
        return
    if left.type == "index_expression" and len(lhs) == 1:
        var = _text(child(left, "operand"))
        key = _literal(child(left, "index"))
        if state.get(var) == _LOOKUP and key is not None:
            state[var + "[" + key + "]"] = _go_value(val, state)
            return
    if any(n.type != "identifier" for n in lhs):
        state.clear()
        return
    name = _text(left)
    if stmt.type == "assignment_statement" and name not in state:
        state.clear()
        return
    value = _go_value(val, state)
    if (
        val.type == "identifier"
        and isinstance(value, _Fact)
        and value.kind
        in {"allow", "map", "lookup", "parsed", "package", "checked-url", "suffix-url"}
    ):
        state.clear()
        return
    for target in lhs:
        var = _text(target)
        if var != "_":
            state[var] = None
            _unbind_dependents(var, state)
    if (
        val.type == "call_expression"
        and _text(child(val, "function")) == "url.Parse"
        and state.get("url") == _PACKAGE
        and len(_args(val)) == 1
        and _args(val)[0].type == "identifier"
        and _text(_args(val)[0]) in state
        and _text(_args(val)[0]) not in {_text(n) for n in lhs}
    ):
        value = _Fact("parsed", _text(_args(val)[0]))
    if name != "_" and value is not None:
        state[name] = value


def _walk(n: Node) -> list[Node]:
    stack = [(n, 0)]
    nodes: list[Node] = []
    while stack:
        item, depth = stack.pop()
        if depth > _MAX_DEPTH or len(nodes) >= _MAX_NODES:
            raise _OverBudget
        nodes.append(item)
        stack.extend((x, depth + 1) for x in _kids(item))
    return nodes


def _escapes(nodes: list[Node], state: dict[str, object]) -> bool:
    """A pointer, alias or unknown receiver can change facts behind our back."""
    for n in nodes:
        if n.type in {
            "func_literal",
            "goto_statement",
            "labeled_statement",
            "go_statement",
        } or (n.type == "unary_expression" and _op(n) == "&"):
            return True
        if n.type != "identifier" or not (parent := n.parent):
            continue
        fact = state.get(_text(n))
        if isinstance(fact, frozenset) and not _string_field(parent, state):
            return True
        if not isinstance(fact, _Fact):
            continue
        if fact in (_ALLOW, _MAP, _LOOKUP, _ADDRESSES, _CHECKED_ADDRESSES):
            if parent.type == "index_expression" and child(parent, "operand") == n:
                continue
            if fact == _ADDRESSES:
                if parent.type == "range_clause" and child(parent, "right") == n:
                    continue
                if (
                    parent.type == "argument_list"
                    and parent.parent
                    and _text(child(parent.parent, "function")) == "len"
                    and state.get("len") == _BUILTIN
                ):
                    continue
            return True
        if fact.kind in {"parsed", "checked-url", "suffix-url", "ip", "literal-ip"}:
            if parent.type == "selector_expression" and _text(
                child(parent, "field")
            ) in {
                "Scheme",
                "Hostname",
                "String",
                "IsLoopback",
                "IsPrivate",
                "IsLinkLocalUnicast",
            }:
                continue
            if (
                parent.type == "binary_expression"
                and _text(child(parent, "right")) == "nil"
            ):
                continue
            return True
    return False


def _checked_range(stmt: Node, state: dict[str, object]) -> bool:
    # Require every element to pass a finite allowlist and the sink to use
    # that same slice. A subsequent lookup of the original hostname is not covered.
    parts = _kids(stmt)
    if len(parts) != 2 or parts[0].type != "range_clause":
        return False
    clause, block = parts
    values = _kids(child(clause, "left"))
    collection = _text(child(clause, "right"))
    body = _body(block)
    if (
        state.get(collection) != _ADDRESSES
        or len(values) != 2
        or _text(values[0]) != "_"
        or not any(n.type == ":=" for n in clause.children)
        or len(body) != 1
        or body[0].type != "if_statement"
    ):
        return False
    item = _text(values[1])
    if item in state or item == "_":
        return False
    local = {**state, item: None}
    _go_if(body[0], local)
    if local.get(item) != _FINITE or not any(
        n.type == "return_statement" for n in _body(child(body[0], "consequence"))
    ):
        return False
    state[collection] = _CHECKED_ADDRESSES
    return True


def _go(raw: bytes, refs: Counter[str] | None) -> _Proofs:
    tree = parser(".go").parse(raw)
    root = tree.root_node
    if root.has_error or not any(n.type == "package_clause" for n in _kids(root)):
        raise SyntaxError
    nodes = _walk(root)
    globals_: dict[str, object] = {
        k: _BUILTIN for k in ("len", "make") if refs is not None and not refs[k]
    }
    for n in nodes:
        if n.type == "import_spec" and child(n, "name") is None:
            path = _literal(child(n, "path"))
            for pkg, standard in _GO_PACKAGES.items():
                if path == standard:
                    globals_[pkg] = _PACKAGE
    for decl in _kids(root):
        if decl.type == "type_declaration":
            for spec in _kids(decl):
                typ = child(spec, "type")
                if typ and typ.type == "struct_type":
                    globals_["struct:" + _text(child(spec, "name"))] = frozenset(
                        _text(child(f, "name"))
                        for group in _kids(typ)
                        for f in _kids(group)
                        if f.type == "field_declaration"
                        and _text(child(f, "type")) == "string"
                        and child(f, "name")
                    )
            continue
        if decl.type not in {"const_declaration", "var_declaration"}:
            continue
        for item in _kids(decl):
            name = _text(child(item, "name"))
            rhs = _kids(child(item, "value"))
            if not name or len(rhs) != 1:
                continue
            if (
                decl.type == "const_declaration"
                and (fixed := _literal(rhs[0])) is not None
            ):
                globals_[name] = fixed
            if (
                decl.type == "var_declaration"
                and name[0].islower()
                and refs is not None
                and refs[name] == 2
                and (mapping := _go_map(rhs[0]))
            ):
                globals_[name] = mapping
    proofs: _Proofs = {}
    for fn in _kids(root):
        if fn.type not in {"function_declaration", "method_declaration"}:
            continue
        state = globals_.copy()
        for param in (
            *_kids(child(fn, "parameters")),
            *_kids(child(fn, "receiver")),
            *_kids(child(fn, "result")),
        ):
            for field in _kids(param):
                if field.type == "identifier":
                    state[_text(field)] = None
        for stmt in _body(child(fn, "body")):
            if len(state) > _MAX_FACTS:
                raise _OverBudget
            descendants = _walk(stmt)
            if _escapes(descendants, state):
                break
            if stmt.type == "for_statement" and _checked_range(stmt, state):
                continue
            if stmt.type == "if_statement":
                _go_if(stmt, state)
                continue
            if stmt.type not in {
                "assignment_statement",
                "short_var_declaration",
                "expression_statement",
                "return_statement",
            }:
                break
            for call in descendants:
                if call.type == "call_expression":
                    _go_check(call, state, proofs)
            if stmt.type in {"assignment_statement", "short_var_declaration"}:
                _assign(stmt, state)
            elif stmt.type == "return_statement":
                break
    return proofs


def _map_references(files: Mapping[str, str]) -> Counter[str] | None:
    # Package maps are mutable. Only model a private literal declaration and
    # one lookup, with no other reference in the available Go snapshot.
    names: Counter[str] = Counter()
    candidates: set[str] = set()
    size = 0
    for index, path in enumerate(files):
        if index >= 32768:
            return None
        if not path.endswith(".go"):
            continue
        text = files[path]
        if len(text) > _MAX_BYTES - size:
            return None
        size += len(text.encode(errors="replace"))
        if size > _MAX_BYTES:
            return None
        for match in re.finditer(r"\bvar\s+([a-z]\w*)\s*=\s*map\b", text):
            candidates.add(match[1])
            if len(candidates) > _MAX_SIGNALS:
                return None
        for match in re.finditer(r"\b(?:func|var|const|type)\s+(len|make)\b", text):
            names[match[1]] += 1
    if candidates:
        for path in files:
            if path.endswith(".go"):
                names.update(
                    m[0] for m in re.finditer(r"\w+", files[path]) if m[0] in candidates
                )
    return names


def apply_context(files: Mapping[str, str], report: Report) -> None:
    """Classify exact, bounded sink constraints. Preserve all scanner receipts."""
    grouped: dict[str, list[tuple[int, Finding, str]]] = defaultdict(list)
    scanned = 0
    reasons: Counter[str] = Counter()
    moved: Counter[str] = Counter()
    counts: Counter[str] = Counter()
    for index, f in enumerate(report.findings):
        rule = _RULES.get(f.id)
        if rule is None:
            continue
        scanned += 1
        counts[rule] += 1
        if scanned > _MAX_SIGNALS:
            reasons["SIGNAL_BUDGET"] += 1
        else:
            grouped[f.evidence.file].append((index, f, rule))
    go_inputs = any(n.endswith(".go") for n in grouped)
    incomplete = go_inputs and (
        bool(report.metadata.get("inventory_gap"))
        or any(n.endswith(".go") for n in report.skipped_files)
    )
    references: Counter[str] | None = Counter()
    if go_inputs:
        references = None if incomplete else _map_references(files)
    decisions: dict[int, str] = {}
    remaining = _MAX_BYTES
    for i, (name, items) in enumerate(grouped.items()):
        if i >= _MAX_FILES:
            reasons["FILE_BUDGET"] += len(items)
            continue
        text = files.get(name) if name.endswith((".go", ".py")) else None
        if text is None:
            reasons["MISSING_OR_UNSUPPORTED_FILE"] += len(items)
            continue
        if len(text) > _MAX_FILE:
            reasons["FILE_BUDGET"] += len(items)
            continue
        try:
            raw = text.encode()
            if len(raw) > min(remaining, _MAX_FILE):
                raise _OverBudget
            remaining -= len(raw)
            if "\r" in text.replace("\r\n", ""):
                raise SyntaxError
            proofs = _go(raw, references) if name.endswith(".go") else _python(text)
        except (_OverBudget, RecursionError):
            reasons["PARSE_BUDGET"] += len(items)
            continue
        except (SyntaxError, ValueError, ImportError, RuntimeError, OverflowError):
            reasons["PARSE_FAILED"] += len(items)
            continue
        lines = text.split("\n")
        for index, f, rule in items:
            e = f.evidence
            if (
                not 1 <= e.line <= len(lines)
                or not e.column
                or e.column < 1
                or f.verified
            ):
                reasons["INELIGIBLE_EVIDENCE"] += 1
                continue
            line = lines[e.line - 1].rstrip("\r")
            if (
                e.column > len(line)
                or hashlib.sha256(line.encode()).hexdigest() != e.digest
            ):
                reasons["EVIDENCE_MISMATCH"] += 1
                continue
            reason = proofs.get((e.line, len(line[: e.column - 1].encode()), rule))
            if isinstance(reason, _Retain):
                reasons[reason.value] += 1
                continue
            if not reason:
                reasons["NO_PROOF"] += 1
                continue
            decisions[index] = reason
            moved[rule] += 1
    if decisions:
        kept = []
        for index, f in enumerate(report.findings):
            if index in decisions:
                basis = f"{f.classification_basis or 'Semgrep'} · {decisions[index]}"
                report.capabilities.append(
                    f.model_copy(update={"classification_basis": basis})
                )
            else:
                kept.append(f)
        report.findings = kept
    report.metadata["context_filter"] = {
        "version": RULE_VERSION,
        "source": RULE_SOURCE,
        "considered": scanned,
        "moved": len(decisions),
        "retained": scanned - len(decisions),
        "considered_by_rule": dict(counts),
        "moved_by_rule": dict(moved),
        "retained_by_rule": dict(counts - moved),
        "constraints": dict(Counter(decisions.values())),
        "retained_reasons": dict(reasons),
        "bytes": _MAX_BYTES - remaining,
        "go_snapshot_budget_exceeded": not incomplete and references is None,
        "go_snapshot_incomplete": incomplete,
    }
