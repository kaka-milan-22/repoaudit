"""Bounded structural checks. Evidence contains locations and digests, never literals."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from tree_sitter import Node

from .language_ir import parser
from .models import Category, Evidence, Finding, Report

RELAY_RETURNS = {
    "react": {"useState": "state", "useMemo": "memo"},
    "react-relay": {
        "useMutation": "mutation",
        "useSubscription": "subscription",
        "fetchQuery": "observable",
        "useFragment": "value",
        "useLazyLoadQuery": "value",
        "usePreloadedQuery": "value",
        "useClientQuery": "value",
        "useRefetchableFragment": "tuple_data",
        "usePaginationFragment": "object_data",
    },
    "relay-runtime": {"readFragment": "value"},
}
RELAY_RESPONSE = "Relay response data"

JS_FUNCTIONS = {"function_declaration", "function_expression", "arrow_function"}


@dataclass(frozen=True)
class Trace:
    steps: tuple[tuple[int, str], ...]

    def via(self, line: int, op: str) -> Trace:
        return Trace((*self.steps[:1], *self.steps[1:][-12:], (line, op)))


def text(n: Node | None) -> str:
    return (n.text or b"")[:2048].decode(errors="replace") if n else ""


def field(n: Node, key: str) -> Node | None:
    return n.child_by_field_name(key)


def nodes(n: Node) -> Iterator[Node]:
    stack = [n]
    while stack:
        item = stack.pop()
        yield item
        stack.extend(reversed(item.named_children))


def js_static_argument(n: Node, depth: int = 0) -> bool:
    if depth > 16 or n.has_error:
        return False
    if n.type in {"null", "true", "false", "number", "string"}:
        return True
    if n.type == "array":
        return all(
            js_static_argument(c, depth + 1)
            for c in n.named_children
            if c.type != "comment"
        )
    if n.type == "object":
        return all(
            prop.type == "pair"
            and (key := field(prop, "key")) is not None
            and key.type in {"property_identifier", "string", "number"}
            and (value := field(prop, "value")) is not None
            and js_static_argument(value, depth + 1)
            for prop in n.named_children
            if prop.type != "comment"
        )
    return False


def js_message_origin_guard(body: Node, param: Node) -> Node | None:
    """Find a callback-level early exit whose fallthrough checks this event."""
    if body.type != "statement_block" or body.has_error:
        return None
    for stmt in body.named_children:
        if stmt.type != "if_statement" or field(stmt, "alternative"):
            continue
        condition, exit_stmt = field(stmt, "condition"), field(stmt, "consequence")
        while condition and condition.type == "parenthesized_expression":
            condition = next(
                (c for c in condition.named_children if c.type != "comment"), None
            )
        if (
            not condition
            or condition.type != "binary_expression"
            or text(field(condition, "operator")) != "!=="
        ):
            continue
        member, literal = field(condition, "left"), field(condition, "right")
        if member and member.type == "string":
            member, literal = literal, member
        if (
            not member
            or member.type != "member_expression"
            or not literal
            or literal.type != "string"
        ):
            continue
        # Opaque origins share the value "null". Keep uncertain spellings conservative.
        if literal.text in {b'"null"', b"'null'"} or any(
            c.type == "escape_sequence" for c in literal.named_children
        ):
            continue
        obj = field(member, "object")
        if (
            not obj
            or obj.type != "identifier"
            or obj.text != param.text
            or text(field(member, "property")) != "origin"
        ):
            continue
        if exit_stmt and exit_stmt.type == "statement_block":
            children = [c for c in exit_stmt.named_children if c.type != "comment"]
            exit_stmt = children[0] if len(children) == 1 else None
        if exit_stmt and exit_stmt.type == "return_statement":
            break
    else:
        return None

    # Accept only direct event property reads; rebinding, shadowing or escape
    # makes identity uncertain. Include the signature (duplicate/default bindings).
    callback = body.parent
    if not callback:
        return None
    for ref in nodes(callback):
        if ref.type == "with_statement":
            return None
        if ref.type not in {
            "identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
        }:
            continue
        if ref.text in {b"eval", b"arguments"}:
            return None
        if ref == param or ref.text != param.text:
            continue
        access = ref.parent
        if (
            not access
            or access.type != "member_expression"
            or field(access, "object") != ref
            or text(field(access, "property")) not in {"origin", "data"}
        ):
            return None
        use = access.parent
        if use and (
            (
                use.type
                in {
                    "assignment_expression",
                    "augmented_assignment_expression",
                    "for_in_statement",
                }
                and field(use, "left") == access
            )
            or use.type in {"update_expression", "unary_expression"}
        ):
            return None
    return stmt


def html_text_slot(value: Node) -> Node | None:
    """A whole fragment or one interpolation in an inert element's text."""
    if value.type != "binary_expression":
        return value
    left, end = field(value, "left"), field(value, "right")
    if not left or left.type != "binary_expression" or not end:
        return None
    start = field(left, "left")
    if (
        text(field(value, "operator")) != "+"
        or text(field(left, "operator")) != "+"
        or not start
        or start.type != "string"
        or end.type != "string"
    ):
        return None
    tag = re.fullmatch(r"<(b|div|span|p|i|em|strong)>", text(start)[1:-1])
    return field(left, "right") if tag and text(end)[1:-1] == f"</{tag[1]}>" else None


def excluded_markup(value: Node, slot: Node, regexes: dict[str, Node]) -> bool:
    # Only an immediate, straight-line branch can establish this constraint.
    expr = value.parent
    # An effectful assignment receiver could reassign the checked variable.
    left = (
        field(expr, "left") if expr and expr.type == "assignment_expression" else None
    )
    receiver = field(left, "object") if left else None
    if (
        not left
        or left.type != "member_expression"
        or not receiver
        or receiver.type != "identifier"
    ):
        return False
    stmt = expr.parent if expr else None
    if not stmt or stmt.type != "expression_statement":
        return False
    branch = stmt.parent
    if branch and branch.type == "statement_block":
        if [c for c in branch.named_children if c.type != "comment"] != [stmt]:
            return False
    else:
        branch = stmt
    parent = branch.parent
    matched = True
    if parent and parent.type == "else_clause":
        matched = False
        parent = parent.parent
    elif not parent or field(parent, "consequence") != branch:
        return False
    if not parent or parent.type != "if_statement":
        return False
    condition = field(parent, "condition")
    if not condition or len(condition.named_children) != 1:
        return False
    call = condition.named_children[0]
    if call.type == "unary_expression" and text(field(call, "operator")) == "!":
        matched = not matched
        call = field(call, "argument") or call
    elif call.type == "binary_expression" and text(field(call, "right")) == "null":
        op = text(field(call, "operator"))
        if op not in {"==", "===", "!=", "!=="}:
            return False
        matched ^= op in {"==", "==="}
        call = field(call, "left") or call
        method = field(call, "function")
        if not method or text(field(method, "property")) != "exec":
            return False
    method = field(call, "function")
    args = field(call, "arguments")
    if matched or not method or not args or len(args.named_children) != 1:
        return False
    arg = args.named_children[0]
    if (
        arg.type != "identifier"
        or arg.text != slot.text
        or text(field(method, "property")) not in {"test", "exec"}
    ):
        return False
    receiver = field(method, "object")
    if receiver and receiver.type == "identifier":
        decl = regexes.get(text(receiver))
        if (
            not decl
            or not decl.parent
            or decl.parent.parent != parent.parent
            or decl.end_byte > parent.start_byte
        ):
            return False
        receiver = field(decl, "value")
    # A plain, stateless class containing exactly the HTML metacharacters.
    pattern = text(receiver)
    return bool(
        receiver
        and receiver.type == "regex"
        and pattern.startswith("/[")
        and pattern.endswith("]/")
        and set(pattern[2:-2]) == set("<>'\"&")
    )


class Inspector:
    def __init__(self, file: str, source: str, report: Report):
        self.file = file
        self.lines = source.split("\n")
        self.report = report
        self.seen: set[tuple[str, int, str]] = set()
        self.offset = 0
        self.error_returns: dict[str, Trace] = {}
        self.function = ""

    def emit(
        self,
        rule: str,
        trace: Trace,
        title: str,
        category: Category,
        cwe: str,
        context: str,
        limit: str,
        fix: str,
    ) -> None:
        key = (rule, trace.steps[-1][0], context)
        if key in self.seen:
            return
        if len(self.seen) >= 64:
            self.report.metadata["boundary_finding_limit_reached"] = True
            return
        self.seen.add(key)
        refs = []
        for row, operation in trace.steps:
            raw = self.lines[row - 1].rstrip("\r")
            refs.append(
                Evidence(
                    file=self.file,
                    line=row,
                    indicator=operation,
                    digest=hashlib.sha256(raw.encode()).hexdigest(),
                )
            )
        uncertain_text = context == "UNKNOWN_HTML_INPUT" or (
            context in {"HTML_ATTRIBUTE", "HTML_TEXT"}
            and trace.steps[0][1] == "network response"
        )
        bucket = self.report.capabilities if uncertain_text else self.report.findings
        bucket.append(
            Finding(
                id=rule,
                title=title,
                severity="INFO" if uncertain_text else "MEDIUM",
                confidence="MEDIUM",
                category=category,
                evidence=refs[-1],
                supporting_evidence=refs[:-1],
                classification_basis=context,
                weaknesses=cwe.split(),
                analysis_limit=limit,
                verification="UNRESOLVED"
                if context == "UNKNOWN_HTML_INPUT"
                else "PARTIAL_PATH",
                recommendation=fix,
            )
        )

    def row(self, n: Node) -> int:
        return self.offset + n.start_point.row + 1

    def javascript(self, source: str, ext: str) -> None:
        # Treat script contents as text. The HTML document is never loaded into a browser.
        slices = (
            (
                (m.start(2), m[2], m[1])
                for m in re.finditer(
                    r"<script\b([^>]*)>(.*?)</script\s*>",
                    source,
                    re.IGNORECASE | re.DOTALL,
                )
            )
            if ext in {".html", ".htm"}
            else [(0, source, None)]
        )
        for start, script, attributes in slices:
            if not re.search(
                r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|setAttribute|\.href|dangerouslySetInnerHTML",
                script,
            ):
                continue
            self.offset = source.count("\n", 0, start)
            root = (
                parser(ext if ext not in {".html", ".htm"} else ".js")
                .parse(script.encode())
                .root_node
            )
            identifiers: dict[str, list[Node]] = {}
            self.js_regexes: dict[str, Node] = {}
            self.js_targets: dict[str, Node] = {}
            declarations: dict[str, list[Node]] = {}
            self.js_string_shadowed = False
            self.js_bind_targets: dict[str, tuple[Node, Node]] = {}
            uncertain_names: set[str] = set()
            imported_names: set[str] = set()
            for item in nodes(root):
                if item.type in {"identifier", "shorthand_property_identifier"}:
                    identifiers.setdefault(text(item), []).append(item)
                if item.type in {
                    "catch_clause",
                    "class_declaration",
                    "function_expression",
                    "import_clause",
                    "augmented_assignment_expression",
                    "update_expression",
                    "for_in_statement",
                    "class",
                }:
                    binding = (
                        field(item, "parameter")
                        or field(item, "name")
                        or field(item, "left")
                        or field(item, "argument")
                    )
                    if binding or item.type == "import_clause":
                        names_set = (
                            imported_names
                            if item.type == "import_clause"
                            else uncertain_names
                        )
                        names_set.update(
                            text(part)
                            for part in nodes(binding or item)
                            if part.type
                            in {
                                "identifier",
                                "type_identifier",
                                "shorthand_property_identifier_pattern",
                            }
                        )
                if item.type in {"function_declaration", "variable_declarator"}:
                    binding_node = field(item, "name")
                    declarations.setdefault(text(binding_node), []).append(item)
                    if binding_node and binding_node.type in {
                        "array_pattern",
                        "object_pattern",
                    }:
                        for binding in nodes(binding_node):
                            if binding.type in {
                                "identifier",
                                "shorthand_property_identifier_pattern",
                            }:
                                declarations.setdefault(text(binding), []).append(
                                    binding
                                )
                elif item.type in {
                    "assignment_expression",
                    "formal_parameters",
                    "arrow_function",
                }:
                    names = (
                        field(item, "left")
                        or field(item, "parameter")
                        or (item if item.type == "formal_parameters" else None)
                    )
                    if names:
                        for ident in nodes(names):
                            if ident.type in {
                                "identifier",
                                "shorthand_property_identifier_pattern",
                            }:
                                declarations.setdefault(text(ident), []).append(ident)
                elif item.type in {
                    "import_clause",
                    "catch_clause",
                    "class_declaration",
                }:
                    shadow_binding = (
                        field(item, "name")
                        if item.type == "class_declaration"
                        else field(item, "parameter")
                        if item.type == "catch_clause"
                        else item
                    )
                    if shadow_binding and any(
                        part.type
                        in {
                            "identifier",
                            "type_identifier",
                            "shorthand_property_identifier_pattern",
                        }
                        and text(part) == "String"
                        for part in nodes(shadow_binding)
                    ):
                        self.js_string_shadowed = True
            # The existing name index also includes receivers of property writes.
            self.js_window_shadowed = "window" in (
                uncertain_names | imported_names
            ) or any(
                not (
                    decl.parent
                    and decl.parent.type == "member_expression"
                    and field(decl.parent, "object") == decl
                )
                for decl in declarations.get("window", [])
            )
            self.js_document_shadowed = "document" in (
                declarations.keys() | uncertain_names | imported_names
            )
            self.js_bound_names = declarations.keys()
            self.js_relay_imports: dict[str, str] = {}
            for statement in root.named_children:
                if statement.type != "import_statement" or any(
                    child.type == "type" for child in statement.children
                ):
                    continue
                module = text(field(statement, "source")).strip("\"'")
                exports = RELAY_RETURNS.get(module)
                if not exports:
                    continue
                for specifier in nodes(statement):
                    if specifier.type != "import_specifier" or any(
                        child.type == "type" for child in specifier.children
                    ):
                        continue
                    imported = text(field(specifier, "name"))
                    local = text(field(specifier, "alias")) or imported
                    if (
                        imported in exports
                        and local not in declarations
                        and local not in uncertain_names
                    ):
                        self.js_relay_imports[local] = exports[imported]
            for name, defs in declarations.items():
                if len(defs) != 1:
                    continue
                decl = defs[0]
                target = (
                    decl
                    if decl.type == "function_declaration"
                    else field(decl, "value")
                )
                if (
                    target
                    and target.type == "regex"
                    and decl.parent
                    and decl.parent.children[0].type == "const"
                    and all(
                        ref == field(decl, "name")
                        or (
                            ref.parent
                            and field(ref.parent, "object") == ref
                            and text(field(ref.parent, "property")) in {"test", "exec"}
                            and ref.parent.parent
                            and field(ref.parent.parent, "function") == ref.parent
                        )
                        for ref in identifiers.get(name, [])
                    )
                ):
                    self.js_regexes[name] = decl
                parent = decl.parent
                if parent and parent.type in {
                    "lexical_declaration",
                    "variable_declaration",
                }:
                    parent = parent.parent
                if parent and parent.type == "export_statement":
                    parent = parent.parent
                if (
                    name not in uncertain_names
                    and name not in imported_names
                    and parent
                    and parent.type in {"program", "statement_block"}
                    and target
                    and target.type in JS_FUNCTIONS
                ):
                    self.js_bind_targets[name] = (parent, target)
                if parent == root and target and target.type in JS_FUNCTIONS:
                    self.js_targets[name] = target
            module_syntax = any(
                child.type in {"import_statement", "export_statement"}
                for child in root.named_children
            ) or re.search(r"\b(?:require\s*\(|module\s*\.|exports\s*\.)", script)
            if attributes is not None:
                # Only an inline script with no attributes is handled here.
                browser_script = not attributes.strip()
            else:
                # A standalone JS file needs a browser DOM signal as well.
                browser_script = (
                    ext == ".js"
                    and "document" not in declarations
                    and any(
                        node.type == "call_expression"
                        and text(field(node, "function"))
                        in {"document.write", "document.writeln"}
                        for node in nodes(root)
                    )
                )
            self.js_global_this = bool(browser_script and not module_syntax)
            self.js_state_updates: dict[int, tuple[str, Trace]] = {}
            self.js_active: set[int] = set()
            self.js_calls = 0
            self.js_visits = 0
            self.js_visit(root, {}, {}, [], 0)

    def js_invoke(
        self, call: Node, env: dict[str, Trace], funcs: dict[str, Trace], depth: int
    ) -> Trace | None:
        callee = field(call, "function")
        args = field(call, "arguments")
        if not callee or not args:
            return None
        values = [a for a in args.named_children if a.type != "comment"]
        target = (
            self.js_targets.get(text(callee)) if callee.type == "identifier" else None
        )
        if callee.type == "parenthesized_expression" and callee.named_children:
            target = callee.named_children[0]
        event = (
            (
                text(callee) == "window.addEventListener"
                or (
                    self.js_global_this
                    and text(callee) == "this.addEventListener"
                    and (statement := call.parent) is not None
                    and statement.type == "expression_statement"
                    and statement.parent is not None
                    and statement.parent.type == "program"
                )
            )
            and len(values) >= 2
            and text(values[0]) in {'"message"', "'message'"}
        )
        event_index = 0
        if event:
            target = (
                self.js_targets.get(text(values[1]))
                if values[1].type == "identifier"
                else values[1]
            )
            if target and target.type == "call_expression":
                method = field(target, "function")
                bound = field(target, "arguments")
                if not method or text(field(method, "property")) != "bind" or not bound:
                    return None
                handler = field(method, "object")
                bound_target = self.js_bind_targets.get(text(handler))
                if (
                    not handler
                    or handler.type != "identifier"
                    or not bound_target
                    or (
                        text(callee) == "window.addEventListener"
                        and self.js_window_shadowed
                    )
                ):
                    return None
                scope, target = bound_target
                ancestor: Node | None = call
                while ancestor and ancestor != scope:
                    ancestor = ancestor.parent
                bound_args = [a for a in bound.named_children if a.type != "comment"]
                if (
                    (
                        target.type != "function_declaration"
                        and target.end_byte > call.start_byte
                    )
                    or not ancestor
                    or not bound_args
                    or bound_args[0].type != "null"
                    or not all(js_static_argument(a) for a in bound_args[1:])
                ):
                    return None
                event_index = len(bound_args) - 1
        if (
            not target
            or target.type not in JS_FUNCTIONS
            or target.start_byte in self.js_active
        ):
            return None
        if self.js_calls >= 256 or len(self.js_active) >= 8:
            self.report.metadata["dom_call_budget_reached"] = True
            return None
        self.js_calls += 1
        self.js_active.add(target.start_byte)
        try:
            local: dict[str, Trace] = {}
            message_param: Node | None = None
            params = field(target, "parameters") or field(target, "parameter")
            for index, param in enumerate(
                (
                    [params]
                    if params.type == "identifier"
                    else [p for p in params.named_children if p.type != "comment"]
                )
                if params
                else []
            ):
                pattern = field(param, "pattern") or param
                if event:
                    if index == event_index:
                        names: list[str] = []
                        if pattern.type == "identifier":
                            message_param = pattern
                            names.append(text(pattern) + ".data")
                        elif pattern.type == "object_pattern":
                            for prop in pattern.named_children:
                                if (
                                    prop.type == "shorthand_property_identifier_pattern"
                                    and text(prop) == "data"
                                ):
                                    names.append("data")
                                elif text(field(prop, "key")) == "data":
                                    binding = field(prop, "value")
                                    if binding and binding.type == "identifier":
                                        names.append(text(binding))
                        for name in names:
                            local[name] = Trace(
                                (
                                    (self.row(call), "browser message data"),
                                    (self.row(param), "callback parameter"),
                                )
                            )
                    continue
                if index >= len(values):
                    break
                actual = values[index]
                pairs = [(pattern, actual)]
                if pattern.type == "object_pattern" and actual.type == "object":
                    props = {
                        text(field(p, "key")): field(p, "value")
                        for p in actual.named_children
                    }
                    pairs = [
                        (field(p, "value") or p, v)
                        for p in pattern.named_children
                        if (v := props.get(text(field(p, "key") or p))) is not None
                    ]
                for ident, expr in pairs:
                    if ident.type in {
                        "identifier",
                        "shorthand_property_identifier_pattern",
                    } and (trace := self.js_value(expr, env, funcs, depth + 1)):
                        local[text(ident)] = trace.via(
                            self.row(call), "call argument"
                        ).via(self.row(ident), "bound parameter")
            body = field(target, "body")
            if not body or not local:
                return None
            returned: list[Trace] = []
            if body.type == "statement_block":
                guard = (
                    js_message_origin_guard(body, message_param)
                    if message_param
                    else None
                )
                if guard and message_param:
                    # A direct sibling after the guard is reached only on fallthrough.
                    # Visit the rejecting arm with the original evidence still live.
                    for stmt in body.named_children:
                        self.js_visit(stmt, local, funcs, returned, depth + 2)
                        if stmt == guard:
                            local.pop(text(message_param) + ".data", None)
                else:
                    self.js_visit(body, local, funcs, returned, depth + 1)
            else:
                self.js_visit(body, local, funcs, returned, depth + 1)
                if trace := self.js_value(body, local, funcs, depth + 1):
                    returned.append(trace)
            return returned[0].via(self.row(call), "call result") if returned else None
        finally:
            self.js_active.remove(target.start_byte)

    def js_relay_next(self, callback: Node) -> Trace | None:
        prop = (
            callback.parent
            if callback.parent and callback.parent.type == "pair"
            else callback
        )
        key = field(prop, "key") or field(prop, "name")
        observer = prop.parent
        if (
            not key
            or key.type != "property_identifier"
            or text(key) != "next"
            or not observer
            or observer.type != "object"
        ):
            return None
        if prop == callback and (
            callback.type != "method_definition"
            or any(c.type in {"get", "set", "*"} for c in callback.children)
        ):
            return None
        for other in observer.named_children:
            if other == prop or other.type == "comment":
                continue
            other_key = field(other, "key") or field(other, "name") or other
            if (
                other_key.type
                not in {"property_identifier", "shorthand_property_identifier"}
                or text(other_key) == "next"
            ):
                return None
        args = observer.parent
        if (
            not args
            or args.type != "arguments"
            or [a for a in args.named_children if a.type != "comment"] != [observer]
        ):
            return None
        call = args.parent
        method = field(call, "function") if call else None
        if not method or text(field(method, "property")) != "subscribe":
            return None
        query = field(method, "object")
        fn = (
            field(query, "function")
            if query and query.type == "call_expression"
            else None
        )
        if (
            not fn
            or fn.type != "identifier"
            or self.js_relay_imports.get(text(fn)) != "observable"
        ):
            return None
        return Trace(((self.row(fn), RELAY_RESPONSE),))

    def js_component_state(self, body: Node) -> None:
        """Resolve immutable hook tuples and registrations in one render scope."""
        if (
            "state" not in self.js_relay_imports.values()
            or body.type != "statement_block"
        ):
            return
        states: dict[str, str] = {}
        mutations: set[str] = set()
        configs: dict[str, Node] = {}
        for stmt in body.named_children:
            if stmt.type == "lexical_declaration" and stmt.children[0].type == "const":
                for decl in stmt.named_children:
                    value, name = field(decl, "value"), field(decl, "name")
                    if not value or not name:
                        continue
                    fn = field(value, "function")
                    hook = self.js_relay_imports.get(text(fn))
                    if name.type == "array_pattern":
                        # Raw slots preserve elisions and reject defaults/rest bindings.
                        slots = [c for c in name.children if c.type != "comment"]
                        if len(slots) >= 3 and slots[1].type == "identifier":
                            if hook == "mutation":
                                mutations.add(text(slots[1]))
                            if (
                                hook == "state"
                                and len(slots) == 5
                                and slots[3].type == "identifier"
                            ):
                                states[text(slots[3])] = text(slots[1])
                    elif name.type == "identifier":
                        config = value
                        if hook == "memo":
                            args = field(value, "arguments")
                            if not args or len(args.named_children) != 2:
                                continue
                            factory, deps = args.named_children
                            if factory.type != "arrow_function" or text(deps) != "[]":
                                continue
                            config = field(factory, "body") or factory
                            if (
                                config.type == "parenthesized_expression"
                                and len(config.named_children) == 1
                            ):
                                config = config.named_children[0]
                        if config.type == "object":
                            configs[text(name)] = config
                continue
            if stmt.type != "expression_statement" or len(stmt.named_children) != 1:
                continue
            call = stmt.named_children[0]
            fn, args = field(call, "function"), field(call, "arguments")
            if (
                not fn
                or fn.type != "identifier"
                or not args
                or len(args.named_children) != 1
            ):
                continue
            config = args.named_children[0]
            if text(fn) in mutations:
                key = "onCompleted"
            elif self.js_relay_imports.get(text(fn)) == "subscription":
                key = "onNext"
            else:
                continue
            if config.type == "identifier":
                saved = configs.get(text(config))
                if not saved:
                    continue
                # A reused, escaped or modified config has uncertain callbacks.
                refs = [
                    ref
                    for ref in nodes(body)
                    if ref.type in {"identifier", "shorthand_property_identifier"}
                    and ref.text == config.text
                ]
                if len(refs) != 2:
                    continue
                config = saved
            if config.type != "object":
                continue
            callbacks = []
            for prop in config.named_children:
                if prop.type == "comment":
                    continue
                prop_key = field(prop, "key") or field(prop, "name")
                if not prop_key or prop_key.type != "property_identifier":
                    break
                if text(prop_key) == key:
                    callbacks.append(field(prop, "value") or prop)
            else:
                if len(callbacks) == 1:
                    update = self.js_response_setter(callbacks[0], states)
                    if update:
                        self.js_state_updates[call.start_byte] = update

    def js_response_setter(
        self, callback: Node, states: dict[str, str]
    ) -> tuple[str, Trace] | None:
        if callback.type not in {
            "arrow_function",
            "method_definition",
            "function_expression",
        } or any(c.type in {"get", "set", "*"} for c in callback.children):
            return None
        params, body = field(callback, "parameters"), field(callback, "body")
        param = field(callback, "parameter")
        if params and len(params.named_children) == 1:
            first = params.named_children[0]
            param = field(first, "pattern") or first
        if not param or param.type != "identifier" or not body:
            return None
        expr = body
        if body.type == "statement_block":
            stmts = [s for s in body.named_children if s.type != "comment"]
            if len(stmts) != 1 or stmts[0].type != "expression_statement":
                return None
            expr = stmts[0].named_children[0]
        fn, args = field(expr, "function"), field(expr, "arguments")
        if (
            not fn
            or fn.type != "identifier"
            or fn.text == param.text
            or not args
            or len(args.named_children) != 1
        ):
            return None
        state = states.get(text(fn))
        source = args.named_children[0]
        while source.type == "member_expression":
            source = field(source, "object") or source.named_children[0]
        if not state or source.type != "identifier" or source.text != param.text:
            return None
        return state, Trace(((self.row(param), RELAY_RESPONSE),)).via(
            self.row(fn), "React state setter"
        )

    def js_visit(
        self,
        n: Node,
        env: dict[str, Trace],
        funcs: dict[str, Trace],
        returns: list[Trace],
        depth: int,
    ) -> None:
        self.js_visits += 1
        if self.js_visits > 200_000:
            self.report.metadata["dom_visit_budget_reached"] = True
            return
        if depth > 64:
            return
        if n.type in {
            "function_declaration",
            "method_definition",
            "function_expression",
            "arrow_function",
        }:
            local: dict[str, Trace] = {}
            if trace := self.js_relay_next(n):
                params = field(n, "parameters")
                first = (
                    next(
                        (p for p in params.named_children if p.type != "comment"), None
                    )
                    if params
                    else field(n, "parameter")
                )
                if first:
                    ident = field(first, "pattern") or first
                    if ident.type == "identifier":
                        local[text(ident)] = trace.via(
                            self.row(ident), "next response parameter"
                        )
            returned: list[Trace] = []
            body = field(n, "body")
            if body:
                self.js_component_state(body)
                self.js_visit(body, local, funcs, returned, depth + 1)
            if returned and self.js_targets.get(text(field(n, "name"))) == n:
                funcs[text(field(n, "name"))] = returned[0]
            return
        if n.type in {"variable_declarator", "assignment_expression"}:
            left = field(n, "name") or field(n, "left")
            right = field(n, "value") or field(n, "right")
            if right and left:
                if re.search(r"\.(?:innerHTML|outerHTML)$", text(left)):
                    self.html_sink(right, env, funcs, self.row(left))
                elif text(left).endswith(".href") and (
                    href := self.js_value(right, env, funcs)
                ):
                    self.dom_finding(
                        href, self.row(right), self.row(left), "URL_ATTRIBUTE"
                    )
                elif left.type in {"member_expression", "subscript_expression"}:
                    # Property writes may change any alias of a saved markup object.
                    for key in tuple(env):
                        if key.endswith(".__html"):
                            del env[key]
                elif left.type == "identifier":
                    for path in (("__html",), ("dangerouslySetInnerHTML", "__html")):
                        key = ".".join((text(left), *path))
                        markup = self.js_markup_value(right, path, env, funcs)
                        if markup:
                            env[key] = markup.via(
                                self.row(left), "markup object binding"
                            )
                        else:
                            env.pop(key, None)
                    trace = self.js_value(right, env, funcs)
                    if trace:
                        env[text(left)] = trace.via(self.row(left), "assignment")
                    else:
                        env.pop(text(left), None)
                elif n.type == "variable_declarator" and left.type in {
                    "array_pattern",
                    "object_pattern",
                }:
                    self.js_bind_relay_data(left, right, env)
        elif n.type == "call_expression":
            if update := self.js_state_updates.get(n.start_byte):
                state, response = update
                env[state] = response.via(self.row(n), "Relay callback registration")
            self.js_invoke(n, env, funcs, depth)
            call = text(field(n, "function"))
            args = field(n, "arguments")
            if (
                call == "React.createElement"
                and "React" not in self.js_bound_names
                and args
                and len(args.named_children) >= 2
                and args.named_children[0].type == "string"
            ):
                markup = self.js_markup_value(
                    args.named_children[1],
                    ("dangerouslySetInnerHTML", "__html"),
                    env,
                    funcs,
                )
                if markup:
                    self.dom_finding(markup, self.row(n), self.row(n), "HTML_FRAGMENT")
            if (
                call.endswith(".setAttribute")
                and args
                and len(args.named_children) == 2
            ):
                attr, val = args.named_children
                if (
                    attr.type == "string"
                    and re.fullmatch(
                        r"on[a-z]+|href", text(attr).strip("\"'"), re.IGNORECASE
                    )
                    and (traced := self.js_value(val, env, funcs))
                ):
                    self.dom_finding(
                        traced,
                        self.row(val),
                        self.row(n),
                        "INLINE_JAVASCRIPT"
                        if "on" in text(attr).lower()[:3]
                        else "URL_ATTRIBUTE",
                    )
            if (
                args
                and args.named_children
                and (
                    call.endswith(".insertAdjacentHTML")
                    or call in {"document.write", "document.writeln"}
                )
            ):
                self.html_sink(args.named_children[-1], env, funcs, self.row(n))
        elif n.type in {"jsx_opening_element", "jsx_self_closing_element"}:
            tag = field(n, "name")
            if tag and re.fullmatch(r"[a-z][a-z0-9-]*", text(tag)):
                for attr in reversed(n.children_by_field_name("attribute")):
                    if attr.type != "jsx_attribute":
                        break  # A later spread can override the HTML prop.
                    children = attr.named_children
                    if not children or text(children[0]) != "dangerouslySetInnerHTML":
                        continue
                    if len(children) == 2 and children[1].type == "jsx_expression":
                        values = children[1].named_children
                        if len(values) == 1 and (
                            markup := self.js_markup_value(
                                values[0], ("__html",), env, funcs
                            )
                        ):
                            row = self.row(attr)
                            self.dom_finding(markup, row, row, "HTML_FRAGMENT")
                    break
        elif n.type == "return_statement" and n.named_children:
            result = self.js_value(n.named_children[0], env, funcs)
            if result:
                returns.append(result.via(self.row(n), "function return candidate"))
        for k in n.named_children:
            self.js_visit(k, env, funcs, returns, depth + 1)

    def js_markup_value(
        self,
        n: Node,
        path: tuple[str, ...],
        env: dict[str, Trace],
        funcs: dict[str, Trace],
    ) -> Trace | None:
        if not path:
            return self.js_value(n, env, funcs)
        if n.type in {"identifier", "member_expression"}:
            return env.get(".".join((text(n), *path)))
        if n.type != "object":
            return None
        for prop in reversed(n.named_children):
            if prop.type == "comment":
                continue
            if prop.type == "shorthand_property_identifier":
                if text(prop) == path[0]:
                    return (
                        env.get(".".join((text(prop), *path[1:])))
                        if len(path) > 1
                        else env.get(text(prop))
                    )
                continue
            key = field(prop, "key")
            if not key or key.type not in {"property_identifier", "string", "number"}:
                return None  # An unknown property can override any earlier key.
            if text(key).strip("\"'") == path[0]:
                value = field(prop, "value")
                return (
                    self.js_markup_value(value, path[1:], env, funcs) if value else None
                )
        return None

    def js_bind_relay_data(
        self, pattern: Node, value: Node, env: dict[str, Trace]
    ) -> None:
        if value.type != "call_expression":
            return
        shape = self.js_relay_imports.get(text(field(value, "function")))
        bindings: list[Node] = []
        if shape == "tuple_data" and pattern.type == "array_pattern":
            # A leading comma is an omitted slot, not the response binding.
            first = next(
                (child for child in pattern.children[1:] if child.type != "comment"),
                None,
            )
            if first and first.type == "identifier":
                bindings.append(first)
        elif shape == "object_data" and pattern.type == "object_pattern":
            for prop in pattern.named_children:
                if (
                    prop.type == "shorthand_property_identifier_pattern"
                    and text(prop) == "data"
                ):
                    bindings.append(prop)
                elif text(field(prop, "key")) == "data":
                    binding = field(prop, "value")
                    if binding and binding.type == "identifier":
                        bindings.append(binding)
        for binding in bindings:
            env[text(binding)] = Trace(((self.row(value), RELAY_RESPONSE),)).via(
                self.row(binding), "Relay response field binding"
            )

    def js_location_string(self, value: Node) -> Trace | None:
        if (
            not self.js_document_shadowed
            and value.type == "member_expression"
            and text(field(value, "object")) == "document"
            and text(field(value, "property")) == "location"
        ):
            return Trace(((self.row(value), "Location stringifier (href)"),))
        return None

    def js_value(
        self, n: Node, env: dict[str, Trace], funcs: dict[str, Trace], depth: int = 0
    ) -> Trace | None:
        if depth > 18:
            return None
        if n.type == "identifier":
            return env.get(text(n))
        if n.type == "subscript_expression":
            obj, index = field(n, "object"), field(n, "index")
            if obj and index and re.fullmatch(r"(?:0|[1-9][0-9]*)", text(index)):
                trace = self.js_value(obj, env, funcs, depth + 1)
                if trace and trace.steps[0][1] == RELAY_RESPONSE:
                    return trace.via(self.row(n), "Relay response index")
            return None
        if n.type == "member_expression":
            if text(n) == "window.name" and not self.js_window_shadowed:
                return Trace(((self.row(n), "browser window name"),))
            if text(n) in env:
                return env[text(n)]
            if text(field(n, "property")) == "length":
                return None
            if re.fullmatch(
                r"(?:window\.)?location\.(?:search|hash|href)|document\.cookie", text(n)
            ):
                return Trace(((self.row(n), "browser-controlled value"),))
            if "document" not in self.js_bound_names and re.fullmatch(
                r"document\s*\.\s*location\s*\.\s*(?:search|hash|href)", text(n)
            ):
                return Trace(((self.row(n), "browser-controlled value"),))
            obj = field(n, "object")
            return self.js_value(obj, env, funcs, depth + 1) if obj else None
        if n.type == "call_expression":
            call = field(n, "function")
            if not call:
                return None
            fn = text(call)
            if self.js_relay_imports.get(fn) == "value":
                return Trace(((self.row(n), RELAY_RESPONSE),))
            if fn == "fetch":
                return Trace(((self.row(n), "network response"),))
            if result := self.js_invoke(n, env, funcs, depth):
                return result
            if fn in funcs:
                return funcs[fn].via(self.row(n), "call returning external data")
            if (
                fn == "JSON.parse"
                and (args := field(n, "arguments"))
                and args.named_children
            ):
                return self.js_value(args.named_children[0], env, funcs, depth + 1)
            if (
                fn == "String"
                and call.type == "identifier"
                and fn not in self.js_bound_names
                and not self.js_string_shadowed
                and (args := field(n, "arguments"))
            ):
                values = [arg for arg in args.named_children if arg.type != "comment"]
                if len(values) == 1:
                    return self.js_location_string(values[0]) or self.js_value(
                        values[0], env, funcs, depth + 1
                    )
            if text(field(call, "property")) == "replace":
                args = field(n, "arguments")
                obj = field(call, "object")
                if (
                    obj
                    and args
                    and len(args.named_children) == 2
                    and text(args.named_children[0]) == r"/<\w+/g"
                    and text(args.named_children[1]) in {"''", '""'}
                ):
                    src = self.js_value(obj, env, funcs, depth + 1)
                    return (
                        src.via(self.row(n), "partial tag-name removal")
                        if src
                        else None
                    )
            if call.type == "member_expression" and text(field(call, "property")) in {
                "json",
                "text",
                "trim",
                "trimLeft",
                "valueOf",
                "sup",
                "toUpperCase",
                "substring",
                "slice",
                "toString",
            }:
                obj = field(call, "object")
                if obj:
                    return self.js_value(obj, env, funcs, depth + 1)
            return None
        if n.type in {
            "await_expression",
            "parenthesized_expression",
            "ternary_expression",
            "binary_expression",
            "template_substitution",
        }:
            if n.type == "binary_expression" and text(field(n, "operator")) != "+":
                return None
            if n.type == "binary_expression" and any(
                c.type == "string" for c in n.named_children
            ):
                for operand in n.named_children:
                    if location := self.js_location_string(operand):
                        return location
            if (
                n.type == "template_substitution"
                and n.named_children
                and (location := self.js_location_string(n.named_children[0]))
            ):
                return location
            for k in (
                n.named_children[1:]
                if n.type == "ternary_expression"
                else n.named_children
            ):
                if trace := self.js_value(k, env, funcs, depth + 1):
                    return trace
        return None

    def html_sink(
        self, value: Node, env: dict[str, Trace], funcs: dict[str, Trace], row: int
    ) -> None:
        slot = html_text_slot(value)
        if (
            slot
            and slot.type == "identifier"
            and excluded_markup(value, slot, self.js_regexes)
        ):
            return
        # Removing quotes preserves markup delimiters in HTML text. Only
        # resolve a single-return, unary helper made of known replacements.
        if slot and slot.type == "call_expression":
            fn = self.js_targets.get(text(field(slot, "function")))
            body = field(fn, "body") if fn else None
            params = field(fn, "parameters") if fn else None
            args = field(slot, "arguments")
            if (
                body
                and len(body.named_children) == 1
                and params
                and len(params.named_children) == 1
                and args
                and len(args.named_children) == 1
            ):
                ret = body.named_children[0]
                if ret.type == "return_statement" and len(ret.named_children) == 1:
                    expr = ret.named_children[0]
                    quotes = 0
                    while expr.type == "call_expression":
                        method = field(expr, "function")
                        inputs = field(expr, "arguments")
                        if (
                            not method
                            or not inputs
                            or text(field(method, "property")) != "replace"
                        ):
                            break
                        parts = inputs.named_children
                        obj = field(method, "object")
                        if (
                            not obj
                            or len(parts) != 2
                            or text(parts[0]) not in {"/'/g", '/"/g'}
                            or parts[1].type != "string"
                            or not re.fullmatch(
                                r"%[0-9A-Fa-f]{2}", text(parts[1])[1:-1]
                            )
                        ):
                            break
                        expr = obj
                        quotes += 1
                    if quotes and text(expr) in {
                        text(params.named_children[0]),
                        text(params.named_children[0]) + ".toString()",
                    }:
                        src = self.js_value(args.named_children[0], env, funcs)
                        if src:
                            self.dom_finding(
                                src.via(
                                    self.row(ret), "quote-only replacement in HTML text"
                                ),
                                self.row(slot),
                                row,
                                "HTML_FRAGMENT",
                            )
                            return
        local = env.copy()

        def walk(n: Node, bindings: dict[str, Trace], depth: int) -> None:
            if depth > 28:
                return
            if n.type == "call_expression":
                fn = field(n, "function")
                if (
                    not fn
                    or fn.type != "member_expression"
                    or text(field(fn, "property")) not in {"map", "join"}
                ):
                    return
                if (
                    fn
                    and fn.type == "member_expression"
                    and text(field(fn, "property")) == "map"
                ):
                    obj = field(fn, "object")
                    src = self.js_value(obj, bindings, funcs) if obj else None
                    args = field(n, "arguments")
                    if src and args and args.named_children:
                        cb = args.named_children[0]
                        params = field(cb, "parameter") or field(cb, "parameters")
                        if params:
                            named = (
                                params
                                if params.type == "identifier"
                                else next(iter(params.named_children), None)
                            )
                            if named:
                                bindings = {
                                    **bindings,
                                    text(named): src.via(
                                        self.row(cb), "collection element"
                                    ),
                                }
            if n.type == "template_string":
                template = n.text or b""
                for sub in n.named_children:
                    if sub.type != "template_substitution" or not sub.named_children:
                        continue
                    expr = sub.named_children[0]
                    prefix = template[
                        max(0, sub.start_byte - n.start_byte - 1024) : sub.start_byte
                        - n.start_byte
                    ].decode(errors="replace")
                    tag = prefix.rsplit("<", 1)[-1]
                    ctx = "HTML_TEXT"
                    if "<" in prefix and ">" not in tag:
                        attr = re.search(
                            r"""\b([\w:-]+)\s*=\s*(["'])(?:(?!\2).)*$""", tag, re.DOTALL
                        )
                        ctx = "HTML_ATTRIBUTE"
                        if attr:
                            if attr[1].lower().startswith("on"):
                                ctx = "INLINE_JAVASCRIPT"
                            elif attr[1].lower() in {"href", "src", "action"}:
                                ctx = "URL_ATTRIBUTE"
                    trace = self.js_location_string(expr) or self.js_value(
                        expr, bindings, funcs
                    )
                    # A helper returning text does not establish JavaScript-context encoding.
                    if (
                        not trace
                        and ctx == "INLINE_JAVASCRIPT"
                        and expr.type == "call_expression"
                    ):
                        args = field(expr, "arguments")
                        if args and len(args.named_children) == 1:
                            trace = self.js_value(
                                args.named_children[0], bindings, funcs
                            )
                            if trace:
                                trace = trace.via(
                                    self.row(expr),
                                    "transform with unverified context encoding",
                                )
                    if trace:
                        self.dom_finding(trace, self.row(expr), row, ctx)
                return
            for k in n.named_children:
                walk(k, bindings, depth + 1)

        walk(value, local, 0)
        if value.type != "template_string" and (
            trace := self.js_location_string(value) or self.js_value(value, env, funcs)
        ):
            self.dom_finding(trace, row, row, "HTML_FRAGMENT")
        elif value.type in {"identifier", "member_expression", "binary_expression"}:
            self.emit(
                "RA-DOM-CAPABILITY",
                Trace(((row, "HTML parser sink"),)),
                "Dynamic markup assignment with unresolved input",
                "Access Control",
                "CWE-79",
                "UNKNOWN_HTML_INPUT",
                "Source and content constraints were not resolved.",
                "Inspect the value origin and encoding before interpreting it as HTML.",
            )

    def dom_finding(self, t: Trace, interpolation: int, row: int, ctx: str) -> None:
        self.emit(
            "RA-DOM-CONTEXT",
            t.via(row, "markup assignment").via(interpolation, ctx),
            "Externally derived value reaches parsed markup",
            "Access Control",
            "CWE-79",
            ctx,
            "Input control, accepted character set, sanitizer guarantees and runtime reachability require review.",
            "Use textContent and event listeners, or verify encoding for the specific sink context.",
        )

    def go_errors(self, source: str) -> None:
        if not re.search(r"NewRequest|\.Do\(|\.Get\(|\.Post\(", source):
            return
        root = parser(".go").parse(source.encode()).root_node
        imports = {
            text(field(n, "name"))
            or text(field(n, "path")).strip('"').rsplit("/", 1)[-1]: text(
                field(n, "path")
            ).strip('"')
            for n in nodes(root)
            if n.type == "import_spec"
        }
        http_names = [key for key, value in imports.items() if value == "net/http"]
        if not http_names:
            return
        http = http_names[0]
        clients = {
            text(field(n, "name"))
            for n in nodes(root)
            if n.type in {"field_declaration", "parameter_declaration", "var_spec"}
            and text(field(n, "type")).lstrip("*") == http + ".Client"
        }
        functions = [
            fn
            for fn in root.named_children
            if fn.type in {"function_declaration", "method_declaration"}
        ]
        for _ in range(2):
            start = len(self.error_returns)
            for fn in functions:
                self.function = (
                    text(field(fn, "name"))
                    if fn.type == "function_declaration"
                    and text(field(fn, "result")) == "error"
                    else ""
                )
                body = field(fn, "body")
                if body:
                    self.go_block(body, {}, http, clients, imports, 0)
            if start == len(self.error_returns):
                break

    def go_block(
        self,
        n: Node,
        state: dict[str, tuple[str, Trace]],
        http: str,
        clients: set[str],
        imports: dict[str, str],
        depth: int,
    ) -> None:
        if depth > 48 or n.type == "func_literal":
            return
        if n.type in {"if_statement", "for_statement", "expression_switch_statement"}:
            state = state.copy()
        if n.type in {"assignment_statement", "short_var_declaration", "var_spec"}:
            left = field(n, "left") or field(n, "name")
            right = field(n, "right") or field(n, "value")
            if not left or not right:
                return
            names = (
                [text(k) for k in left.named_children]
                if left.type == "expression_list"
                else [text(left)]
            )
            val = (
                right.named_children[0]
                if right.type == "expression_list" and right.named_children
                else right
            )
            previous = state.copy()
            for key in names:
                state.pop(key, None)
            if len(names) == 1 and (entry := previous.get(text(val))):
                state[names[0]] = entry
                return
            if (
                val.type == "call_expression"
                and text(field(val, "function")) == "os.Getenv"
                and re.search(
                    r"token|passw|secret|api.key",
                    text(field(val, "arguments")),
                    re.IGNORECASE,
                )
            ):
                state[names[0]] = (
                    "credential",
                    Trace(
                        ((self.row(val), "credential-designated environment lookup"),)
                    ),
                )
                return
            if val.type == "call_expression":
                callee = text(field(val, "function"))
                if len(names) == 1 and callee in self.error_returns:
                    state[names[0]] = (
                        "error",
                        self.error_returns[callee].via(
                            self.row(val), "same-file function error result"
                        ),
                    )
                    return
                a = field(val, "arguments")
                args = a.named_children if a else []
                if callee in {
                    http + ".NewRequest",
                    http + ".NewRequestWithContext",
                    http + ".Get",
                    http + ".Post",
                }:
                    pos = (
                        2
                        if callee.endswith("WithContext")
                        else 1
                        if callee.endswith("NewRequest")
                        else 0
                    )
                    if len(args) > pos and len(names) == 2:
                        url = self.secret_url(args[pos], previous)
                        if url:
                            t = url.via(self.row(val), "credential-bearing request URL")
                            if "NewRequest" in callee:
                                state[names[0]] = ("request", t)
                            state[names[1]] = (
                                "error",
                                t.via(self.row(val), "HTTP error may include URL"),
                            )
                        return
                if callee.endswith(".Do") and args and len(names) == 2:
                    receiver = callee[:-3]
                    req = previous.get(text(args[0]))
                    if (
                        req
                        and req[0] == "request"
                        and (
                            receiver == http + ".DefaultClient"
                            or receiver.rsplit(".", 1)[-1] in clients
                        )
                    ):
                        state[names[1]] = (
                            "error",
                            req[1].via(
                                self.row(val), "HTTP transport error may include URL"
                            ),
                        )
                    return
                if len(names) == 1 and callee == "fmt.Errorf":
                    err = self.raw_error(val, previous)
                    if err:
                        state[names[0]] = (
                            "error",
                            err.via(self.row(val), "wrapped error"),
                        )
            if assigned_url := self.secret_url(val, previous):
                state[names[0]] = ("url", assigned_url)
            return
        if n.type == "return_statement" or n.type == "call_expression":
            sink = "ERROR_RETURN"
            if n.type == "call_expression":
                callee = text(field(n, "function"))
                mod, _, method = callee.rpartition(".")
                if imports.get(mod) in {"log", "log/slog", "fmt"} and re.fullmatch(
                    r"Print(?:f|ln)?|Error|Warn|Info|Debug", method
                ):
                    sink = "LOG_OUTPUT"
                elif callee == http + ".Error":
                    sink = "HTTP_ERROR_RESPONSE"
                else:
                    sink = ""
            if sink and (err := self.raw_error(n, state)):
                if sink == "ERROR_RETURN" and self.function:
                    self.error_returns.setdefault(
                        self.function,
                        err.via(self.row(n), "error returned from function"),
                    )
                self.emit(
                    "RA-CREDENTIAL-ERROR",
                    err.via(self.row(n), sink),
                    "Credential-bearing HTTP error crosses a reporting boundary",
                    "Privacy",
                    "CWE-209 CWE-200" + (" CWE-532" if sink == "LOG_OUTPUT" else ""),
                    sink,
                    "Requires a URL-bearing failure. Caller dispatch, downstream persistence and runtime disclosure remain unverified.",
                    "Return a fixed diagnostic category and log only validated non-secret fields.",
                )
        for k in n.named_children:
            self.go_block(k, state, http, clients, imports, depth + 1)

    def raw_error(
        self, n: Node, state: dict[str, tuple[str, Trace]], depth: int = 0
    ) -> Trace | None:
        if depth > 32:
            return None
        if depth > 32:
            return None
        for k in n.named_children:
            if k.type == "call_expression":
                callee = text(field(k, "function"))
                if callee.endswith(".Error"):
                    entry = state.get(callee[:-6])
                    if entry and entry[0] == "error":
                        return entry[1]
                if callee not in {"fmt.Errorf", "fmt.Sprintf", "errors.Join"}:
                    continue
            if k.type == "identifier":
                entry = state.get(text(k))
                if entry and entry[0] == "error":
                    return entry[1]
            if k.type in {"argument_list", "expression_list", "call_expression"} and (
                t := self.raw_error(k, state, depth + 1)
            ):
                return t
        return None

    def secret_url(self, n: Node, state: dict[str, tuple[str, Trace]]) -> Trace | None:
        entry = state.get(text(n))
        if entry and entry[0] == "url":
            return entry[1]
        if n.type not in {"binary_expression", "call_expression"}:
            return None
        if n.type == "call_expression" and text(field(n, "function")) != "fmt.Sprintf":
            return None
        if "://" not in text(n):
            return None
        for part in nodes(n):
            binding = state.get(text(part)) if part.type == "identifier" else None
            if binding and binding[0] == "credential":
                return binding[1].via(self.row(n), "URL construction")
            if part.type in {"identifier", "field_identifier"} and re.search(
                r"token|password|secret|apikey|api_key|credential",
                text(part),
                re.IGNORECASE,
            ):
                return Trace(
                    (
                        (self.row(part), "credential-designated variable or field"),
                        (self.row(n), "URL construction"),
                    )
                )
        return None

    def temporary(self) -> None:
        paths: dict[str, Trace] = {}
        literal = r"""["']?(/(?:var/)?tmp/[^\s"';]+)"""
        for row, line in enumerate(self.lines, 1):
            if len(line) > 2048 or line.lstrip().startswith(("#", "//")):
                continue
            binding = re.match(
                r"""\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*(.*)""", line
            )
            if binding:
                paths.pop(binding[1], None)
                if re.match(literal, binding[2]) and not re.search(
                    r"mktemp|uuid|urandom|rand\.", binding[2], re.IGNORECASE
                ):
                    paths[binding[1]] = Trace(
                        ((row, "predictable shared temporary path"),)
                    )
            op = re.match(
                r"\s*(?:mkdir\s+-p\s+(?:--\s+)?|(?:cat|printf|echo)\b[^;|]*?\s>\s*)(.+)",
                line,
            )
            if not op:
                continue
            arg = op[1].lstrip()
            ref = re.match(r"""["']?\$?\{?(\w+)""", arg)
            trace = paths.get(ref[1]) if ref else None
            if not trace and re.match(literal, arg):
                trace = Trace(((row, "fixed path below shared temporary directory"),))
            if trace:
                self.temp_finding(trace, row)

    def temp_finding(self, trace: Trace, row: int, *, file_write: bool = False) -> None:
        self.emit(
            "RA-TMP-SHARED",
            trace.via(row, "nonexclusive create, reuse or write"),
            "Predictable path reused in shared temporary storage",
            "Access Control",
            " ".join(
                [
                    "CWE-377",
                    "CWE-59" if file_write else "CWE-379",
                    *(
                        ["CWE-367"]
                        if any(
                            op == "separate filesystem check" for _, op in trace.steps
                        )
                        else []
                    ),
                ]
            ),
            "SHARED_TEMP_CREATE",
            "Another local principal must be able to pre-create or influence the path. Link following, permissions and actual compromise are unverified.",
            "Create a private random directory or use atomic exclusive creation and restrictive permissions.",
        )

    def code_temp(self, source: str, ext: str) -> None:
        root = parser(ext).parse(source.encode()).root_node

        def path_trace(n: Node | None, env: dict[str, Trace]) -> Trace | None:
            if n is None:
                return None
            if n.type == "expression_list" and n.named_children:
                n = n.named_children[0]
            value = text(n)
            if n.type == "identifier":
                return env.get(value)
            if n.type in {
                "string",
                "interpreted_string_literal",
                "raw_string_literal",
            } and re.fullmatch(r"""["'`]/(?:var/)?tmp/[a-zA-Z0-9._/-]+["'`]""", value):
                return Trace(
                    ((self.row(n), "fixed path below shared temporary directory"),)
                )
            if n.type == "call" and text(field(n, "function")) == "tempfile.mktemp":
                return Trace(
                    ((self.row(n), "temporary name generated without reservation"),)
                )
            return None

        def visit(n: Node, env: dict[str, Trace], depth: int) -> None:
            if depth > 64:
                return
            if n.type in {
                "function_definition",
                "function_declaration",
                "method_declaration",
                "class_definition",
            }:
                env = {}
            if n.type in {"if_statement", "for_statement", "while_statement"}:
                env = env.copy()
            if n.type in {
                "assignment",
                "short_var_declaration",
                "assignment_statement",
                "var_spec",
            }:
                name = text(field(n, "left") or field(n, "name"))
                result = path_trace(field(n, "right") or field(n, "value"), env)
                if result:
                    env[name] = result
                else:
                    env.pop(name, None)
            if n.type in {"call", "call_expression"}:
                fn = text(field(n, "function"))
                args = field(n, "arguments")
                if args and args.named_children:
                    traced = path_trace(args.named_children[0], env)
                    values = [text(c).replace(" ", "") for c in args.named_children[1:]]
                    if traced and (
                        fn in {"os.Create", "os.WriteFile", "os.MkdirAll"}
                        or fn == "os.makedirs"
                        and "exist_ok=True" in values
                        or fn == "open"
                        and any(
                            re.fullmatch(r"""(?:mode=)?["'][wa][bt+]*["']""", v)
                            for v in values
                        )
                    ):
                        parent = n.parent
                        for _ in range(12):
                            if not parent or parent.type in {
                                "function_definition",
                                "function_declaration",
                            }:
                                break
                            if parent.type == "if_statement":
                                condition = field(parent, "condition")
                                if condition and any(
                                    text(field(check, "function"))
                                    in {
                                        "os.path.exists",
                                        "os.path.islink",
                                        "os.path.lexists",
                                    }
                                    and (test_args := field(check, "arguments"))
                                    and test_args.named_children
                                    and text(test_args.named_children[0])
                                    == text(args.named_children[0])
                                    for check in nodes(condition)
                                    if check.type == "call"
                                ):
                                    traced = traced.via(
                                        self.row(condition), "separate filesystem check"
                                    )
                                    break
                            parent = parent.parent
                        self.temp_finding(
                            traced,
                            self.row(n),
                            file_write=fn in {"open", "os.WriteFile", "os.Create"},
                        )
            for c in n.named_children:
                visit(c, env, depth + 1)

        visit(root, {}, 0)


def inspect_file(name: str, source: str, r: Report) -> None:
    ext = PurePosixPath(name).suffix.lower()
    if ext not in {
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".mjs",
        ".cjs",
        ".htm",
        ".html",
        ".go",
        ".sh",
        ".bash",
        ".py",
    }:
        return
    if len(source.encode()) > 256 << 10:
        r.metadata["boundary_oversize_files"] = (
            int(str(r.metadata.get("boundary_oversize_files", 0))) + 1
        )
        return
    check = Inspector(name, source, r)
    if ext == ".go":
        check.go_errors(source)
    if ext in {".py", ".go"}:
        if "/tmp/" in source or "mktemp" in source:
            check.code_temp(source, ext)
    elif ext in {".sh", ".bash"}:
        if "/tmp/" in source:
            check.temporary()
    else:
        check.javascript(source, ext)
