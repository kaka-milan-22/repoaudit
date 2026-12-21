"""Lower selected Tree-sitter expressions to a small, language-neutral flow IR."""

from __future__ import annotations

import hashlib
import importlib
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import PurePosixPath

from tree_sitter import Language, Node, Parser, Tree

GRAMMARS = {
    ".py": ("python", "language"),
    ".rs": ("rust", "language"),
    ".go": ("go", "language"),
    ".js": ("javascript", "language"),
    ".jsx": ("javascript", "language"),
    ".mjs": ("javascript", "language"),
    ".cjs": ("javascript", "language"),
    ".ts": ("typescript", "language_typescript"),
    ".tsx": ("typescript", "language_tsx"),
}
FUNCTIONS = {
    "function_definition",
    "function_item",
    "function_declaration",
    "method_declaration",
    "method_definition",
    "arrow_function",
    "function_expression",
}
IDENT = {
    "identifier",
    "field_identifier",
    "property_identifier",
    "type_identifier",
    "shorthand_property_identifier",
    "package_identifier",
}
BLOCK = {
    "block",
    "statement_block",
    "statement_list",
    "program",
    "lexical_declaration",
    "variable_declaration",
    "expression_statement",
    "var_declaration",
}
CONTROL = {
    "if_expression",
    "if_statement",
    "match_expression",
    "switch_statement",
    "for_statement",
    "for_expression",
    "while_expression",
    "while_statement",
    "try_statement",
    "select_statement",
}
SIGNAL = re.compile(
    r"os\.LookupEnv|os\.WriteFile|\.writeFile|\.write_(?:bytes|text)|logging\.|console\.|log\.|net\.Lookup|"
    r"os\.getenv|os\.environ|requests\.|httpx\.|socket\.|dns\.|env::var|env\.Get|os\.Getenv|os\.Environ|process\.env|readFile|read_to_string|fs::read|os\.ReadFile|os\.Open\(|Agent\(|sign_ssh_data|keyring|keytar|cookies\.get|clipboard|document\.cookie|localStorage|fetch\(|axios\.|\.send\(|http\.Post|Command::new|exec\.Command|sendBeacon|child_process|WebSocket|\.body\(|\.json\(|\.header\(|http\.NewRequest|\.Do\("
)


@lru_cache(maxsize=8)
def parser(ext: str) -> Parser:
    package, symbol = GRAMMARS[ext]
    binding = importlib.import_module("tree_sitter_" + package)
    return Parser(Language(getattr(binding, symbol)()))


def txt(n: Node | None) -> str:
    return (n.text or b"")[:1024].decode("utf8", errors="replace") if n else ""


def child(n: Node, *fields: str) -> Node | None:
    return next(
        (v for f in fields if (v := n.child_by_field_name(f)) is not None), None
    )


@dataclass(frozen=True, slots=True)
class Expr:
    op: str
    name: str
    line: int
    children: tuple[Expr, ...] = ()
    negated: bool = False
    byte_column: int = 0
    block_local: bool = False


@dataclass(slots=True)
class Function:
    file: str
    name: str
    params: tuple[str, ...]
    start: int
    end: int
    line: int
    candidate: bool
    exported: bool = False
    free: bool = True
    calls: tuple[str, ...] = ()
    owner: str = ""
    trait: str = ""
    types: tuple[str, ...] = ()


@dataclass(slots=True)
class Unit:
    name: str
    aliases: dict[str, str] = field(default_factory=dict)
    funcs: list[Function] = field(default_factory=list)
    modules: set[str] = field(default_factory=set)
    package: str = ""
    error: bool = False


def index(name: str, tree: Tree) -> Unit:
    u = Unit(name, error=tree.root_node.has_error)
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type in FUNCTIONS:
            ident = child(n, "name") or (
                child(n.parent, "name")
                if n.parent and n.parent.type == "variable_declarator"
                else None
            )
            body = child(n, "body")
            params = child(n, "parameters", "parameter")
            if not ident or not body:
                continue
            names = []
            types = []
            impl = n.parent.parent if n.parent else None
            owner = (
                txt(child(impl, "type")) if impl and impl.type == "impl_item" else ""
            )
            trait = txt(child(impl, "trait")) if impl and owner else ""
            receiver = child(n, "receiver")
            if receiver and receiver.named_children:
                declaration = receiver.named_children[0]
                owner = txt(child(declaration, "type")).lstrip("*")
                names.append(txt(child(declaration, "name")))
                types.append(owner)
            for p in (
                params.named_children
                if params and params.type not in IDENT
                else [params]
                if params
                else []
            ):
                if p.type == "parameter_declaration":
                    # Go shares the last type across all parameters in a group.
                    group = p.children_by_field_name("name")
                    names.extend([txt(item) for item in group] or [""])
                    types.extend([txt(child(p, "type"))] * max(1, len(group)))
                    continue
                if p.type == "typed_parameter" and p.named_children:
                    names.append(txt(p.named_children[0]))
                    types.append(txt(child(p, "type")))
                    continue
                names.append(
                    "self"
                    if p.type == "self_parameter"
                    else txt(p if p.type in IDENT else child(p, "pattern", "name"))
                )
                types.append(
                    owner if p.type == "self_parameter" else txt(child(p, "type"))
                )
            body_text = (body.text or b"").decode("utf8")
            scope = n.parent
            exported = False
            while scope and scope.type in {
                "export_statement",
                "lexical_declaration",
                "variable_declarator",
            }:
                exported |= scope.type == "export_statement"
                scope = scope.parent
            free = bool(scope and scope.type in {"source_file", "program", "module"})
            u.funcs.append(
                Function(
                    name,
                    txt(ident),
                    tuple(names),
                    body.start_byte,
                    body.end_byte,
                    n.start_point.row + 1,
                    bool(SIGNAL.search(body_text)),
                    exported,
                    free and not owner,
                    tuple(
                        dict.fromkeys(
                            re.findall(r"(?<![.\w])([a-zA-Z_]\w{0,80})\s*\(", body_text)
                        )
                    )[:64],
                    owner,
                    trait,
                    tuple(types),
                )
            )
            continue
        if n.type == "import_from_statement":
            module = txt(child(n, "module_name"))
            for item in n.children_by_field_name("name"):
                imported = txt(child(item, "name") or item)
                u.aliases[txt(child(item, "alias")) or imported] = (
                    module + "#" + imported
                )
        elif n.type == "import_statement" and name.endswith(".py"):
            for item in n.children_by_field_name("name"):
                mod = txt(child(item, "name") or item)
                u.aliases[txt(child(item, "alias")) or mod] = mod
        elif n.type == "import_statement":
            module = txt(child(n, "source")).strip("\"'")
            if module in {
                "fs",
                "node:fs",
                "keytar",
                "fs/promises",
                "node:fs/promises",
                "dns",
                "node:dns",
                "axios",
                "child_process",
                "node:child_process",
            }:
                clause = next(
                    (part for part in n.named_children if part.type == "import_clause"),
                    None,
                )
                for binding in clause.named_children if clause else []:
                    if binding.type == "named_imports":
                        for spec in binding.named_children:
                            member = txt(child(spec, "name"))
                            if member:
                                u.aliases[txt(child(spec, "alias")) or member] = (
                                    module + "." + member
                                )
                    elif binding.type == "identifier":
                        u.aliases[txt(binding)] = module
                    elif binding.type == "namespace_import" and binding.named_children:
                        u.aliases[txt(binding.named_children[-1])] = module
                continue
            for m in re.finditer(
                r"\b([\w$]+)(?:\s+as\s+([\w$]+))?\b",
                txt(n).partition("from")[0].split("import", 1)[-1],
            ):
                u.aliases[m[2] or m[1]] = module + "#" + m[1]
        elif n.type == "import_spec":
            module = txt(child(n, "path")).strip('"')
            u.aliases[txt(child(n, "name")) or module.split("/")[-1]] = module
        elif n.type == "mod_item":
            u.modules.add(txt(child(n, "name")))
        elif n.type == "package_clause":
            u.package = txt(n.named_children[-1])
        elif n.type == "use_declaration":
            path = txt(child(n, "argument"))
            if re.fullmatch(r"[\w:]+", path):
                u.aliases[path.split("::")[-1]] = path
        elif n.type == "variable_declarator":
            required = re.fullmatch(
                r"""require\(["']([^"']+)["']\)""", txt(child(n, "value"))
            )
            if required:
                u.aliases[txt(child(n, "name"))] = required[1]
        stack.extend(reversed(n.named_children))
    root = tree.root_node
    if root.type == "program" and any(
        n.type
        in {"lexical_declaration", "variable_declaration", "expression_statement"}
        for n in root.named_children
    ):
        u.funcs.append(
            Function(
                name,
                "<module>",
                (),
                root.start_byte,
                root.end_byte,
                1,
                True,
                free=False,
            )
        )
    return u


def expr(n: Node | None, depth: int = 0) -> Expr:
    if n is None or depth > 48:
        return Expr("unknown", "depth or missing operand", 0)
    typ = n.type
    line = n.start_point.row + 1
    column = n.start_point.column

    def sub(v: Node | None) -> Expr:
        return expr(v, depth + 1)

    def kids(nodes: list[Node]) -> tuple[Expr, ...]:
        return tuple(sub(v) for v in nodes[:48])

    if typ == "type_conversion_expression" and txt(child(n, "type")) in {
        "[]byte",
        "string",
        "[]rune",
    }:
        return Expr("combine", txt(child(n, "type")), line, (sub(child(n, "operand")),))
    if typ == "await_expression" and n.named_children:
        return Expr("await", "", line, (sub(n.named_children[0]),), byte_column=column)
    if (
        typ == "subscript"
        and (part := child(n, "subscript"))
        and part.type == "slice"
        and re.fullmatch(r"-?\d*:-?\d*", txt(part))
    ):
        return Expr("combine", "slice", line, (sub(child(n, "value")),))
    if typ in {"subscript_expression", "subscript", "index_expression"}:
        return Expr("index", "", line, kids(n.named_children), byte_column=column)
    if typ in {"true", "false"}:
        return Expr("bool", typ, line)
    if typ in IDENT or typ in {"scoped_identifier", "self"}:
        return Expr("name", txt(n), line)
    if typ in {
        "string",
        "string_literal",
        "raw_string_literal",
        "interpreted_string_literal",
        "int_literal",
        "integer",
        "nil",
        "true",
        "false",
    }:
        return Expr("literal", txt(n).strip("\"'"), line)
    if typ in {
        "field_expression",
        "member_expression",
        "selector_expression",
        "attribute",
    }:
        return Expr(
            "field",
            txt(child(n, "field", "property", "attribute")),
            line,
            (sub(child(n, "value", "object", "operand")),),
            byte_column=column,
        )
    if typ in {"call_expression", "new_expression", "call"}:
        target = child(n, "function", "constructor")
        args = child(n, "arguments")
        return Expr(
            "call",
            txt(target),
            line,
            (sub(target), *kids(args.named_children if args else [])),
            byte_column=column,
        )
    if typ in {"pair", "field_initializer", "keyed_element", "keyword_argument"}:
        return Expr(
            "pair",
            txt(child(n, "key", "field", "name")).strip("\"'"),
            line,
            (sub(child(n, "value")),),
        )
    if typ in {
        "object",
        "dictionary",
        "struct_expression",
        "literal_value",
        "field_initializer_list",
        "composite_literal",
    }:
        body = child(n, "body")
        return Expr(
            "object",
            txt(child(n, "name", "type"))
            if typ in {"struct_expression", "composite_literal"}
            else "",
            line,
            tuple(
                Expr("pair", txt(item), item.start_point.row + 1, (sub(item),))
                if item.type == "shorthand_property_identifier"
                else sub(item)
                for item in (body or n).named_children[:48]
            ),
        )
    if (
        typ
        in {
            "try_expression",
            "reference_expression",
            "parenthesized_expression",
            "unary_expression",
            "literal_element",
            "expression_list",
            "type_assertion",
            "as_expression",
        }
        and n.named_children
    ):
        return sub(n.named_children[0])
    if (
        typ in {"binary_expression", "binary_operator"}
        and txt(child(n, "operator")) == "+"
    ):
        return Expr("concat", "+", line, kids(n.named_children))
    if typ in {
        "list",
        "tuple",
        "binary_expression",
        "template_string",
        "template_substitution",
        "array",
        "slice_expression",
    }:
        return Expr("combine", typ, line, kids(n.named_children))
    if typ == "macro_invocation":
        macro = txt(child(n, "macro"))
        if macro in {
            "log::info",
            "log::warn",
            "log::error",
            "tracing::info",
            "tracing::warn",
            "tracing::error",
        }:
            return Expr(
                "logging",
                macro,
                line,
                kids(n.named_children[-1].named_children),
                byte_column=column,
            )
        if macro in {"format", "json", "serde_json::json"}:
            tokens = n.named_children[-1]
            return Expr("combine", macro + "!", line, kids(tokens.named_children))
    return Expr("unknown", typ, line)


def guard(n: Node | None) -> tuple[str, bool] | None:
    """Canonical fact key and polarity for side-effect-free conditions."""
    if n and n.type == "parenthesized_expression" and n.named_children:
        n = n.named_children[0]
    if n is None:
        return None
    if n.type in {"true", "false"}:
        return "#" + n.type, False
    if n.type == "identifier":
        return txt(n), False
    if n.type == "not_operator" or (
        n.type == "unary_expression" and txt(child(n, "operator")) == "!"
    ):
        operand = child(n, "argument", "operand")
        if operand and operand.type == "identifier":
            return txt(operand), True
    if n.type == "binary_expression" and txt(child(n, "operator")) in {"==", "!="}:
        left, right = child(n, "left"), child(n, "right")
        if left and right and left.type == "identifier" and right.type == "nil":
            return "#nil:" + txt(left), txt(child(n, "operator")) == "!="
    return None


def statements(body: Node, depth: int = 0) -> list[Expr]:
    if (
        body.parent
        and body.parent.type == "arrow_function"
        and body.type != "statement_block"
    ):
        return [Expr("return", "", body.start_point.row + 1, (expr(body),))]
    result: list[Expr] = []
    stack = [body]
    while stack and len(result) < 512:
        n = stack.pop()
        if n.type in BLOCK:
            stack.extend(reversed(n.named_children))
        elif n.type in {
            "variable_declarator",
            "let_declaration",
            "short_var_declaration",
            "assignment_statement",
            "assignment_expression",
            "var_spec",
            "assignment",
        }:
            lhs = child(n, "pattern", "name", "left")
            rhs = child(n, "value", "right")
            if (
                rhs
                and rhs.type == "arrow_function"
                and depth == 0
                and body.type == "program"
            ):
                # Retain the indexed function identity for module-level calls.
                continue
            targets = (
                lhs.named_children if lhs and lhs.type == "expression_list" else [lhs]
            )
            local = depth > 0 and (
                n.type in {"short_var_declaration", "var_spec", "let_declaration"}
                or (
                    n.type == "variable_declarator"
                    and n.parent is not None
                    and n.parent.type == "lexical_declaration"
                )
            )
            if lhs and lhs.type == "object_pattern":
                for item in lhs.named_children:
                    prop = txt(child(item, "key") or item)
                    var = txt(child(item, "value") or item)
                    result.append(
                        Expr(
                            "assign",
                            var,
                            n.start_point.row + 1,
                            (Expr("field", prop, n.start_point.row + 1, (expr(rhs),)),),
                            block_local=local,
                        )
                    )
                continue
            result.append(
                Expr(
                    "assign",
                    txt(targets[0]) if targets else "",
                    n.start_point.row + 1,
                    (expr(rhs),),
                    block_local=local,
                )
            )
            for target in targets[1:]:
                result.append(
                    Expr("kill", txt(target), n.start_point.row + 1, block_local=local)
                )
        elif n.type in {"return_statement", "return_expression"}:
            result.append(
                Expr(
                    "return",
                    "",
                    n.start_point.row + 1,
                    (expr(n.named_children[0]),) if n.named_children else (),
                )
            )
        elif n.type in FUNCTIONS or n.type in {
            "import_statement",
            "import_from_statement",
            "class_definition",
            "export_statement",
            "class_declaration",
        }:
            continue
        elif (
            n.type == "if_statement"
            and depth < 4
            and n.child_by_field_name("initializer") is None
        ):
            condition = guard(child(n, "condition"))
            consequence = child(n, "consequence")
            others = n.children_by_field_name("alternative")
            alternative = others[0] if len(others) == 1 else None
            if (
                not condition
                or not consequence
                or len(others) > 1
                or alternative
                and alternative.type not in {"else_clause", "block"}
            ):
                result.append(Expr("barrier", n.type, n.start_point.row + 1))
                continue
            branches = [
                consequence,
                alternative.named_children[-1]
                if alternative
                and alternative.type == "else_clause"
                and alternative.named_children
                else alternative,
            ]
            result.append(
                Expr(
                    "branch",
                    condition[0],
                    n.start_point.row + 1,
                    tuple(
                        Expr(
                            "block",
                            "",
                            n.start_point.row + 1,
                            tuple(statements(branch, depth + 1)) if branch else (),
                        )
                        for branch in branches
                    ),
                    negated=condition[1],
                )
            )
        elif n.type in CONTROL:
            result.append(Expr("barrier", n.type, n.start_point.row + 1))
        elif n.type not in {
            "line_comment",
            "block_comment",
            "comment",
            "empty_statement",
        }:
            e = expr(n)
            if (
                n.parent == body
                and n == body.named_children[-1]
                and body.type == "block"
                and n.type != "expression_statement"
            ):
                result.append(Expr("return", "", e.line, (e,)))
            else:
                result.append(e)
    if stack:
        result.append(Expr("barrier", "statement limit", body.start_point.row + 1))
    return result


def js_module(file: str, spec: str, units: dict[str, Unit]) -> str | None:
    if not spec.startswith("."):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(file), spec))
    return next(
        (
            n
            for n in (
                base,
                *(base + ext for ext in (".ts", ".tsx", ".js", ".jsx")),
                base + "/index.ts",
                base + "/index.js",
            )
            if n in units
        ),
        None,
    )


class ParseCache:
    def __init__(self, files: Mapping[str, str]):
        self.files = files
        self.hashes: dict[str, str] = {}
        self.parse = lru_cache(maxsize=6)(self._parse)

    def _parse(self, name: str) -> Tree:
        raw = self.files[name].encode()
        self.hashes[name] = hashlib.sha256(raw).hexdigest()
        return parser(PurePosixPath(name).suffix).parse(raw)
