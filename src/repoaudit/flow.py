"""Conservative straight-line Python expression tracking. No imports are executed."""

import ast
import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .acquisition import Snapshot
from .models import Evidence, Finding, Flow, Report
from .sensitive_paths import credential_path


def source_column(line: str, byte_offset: int) -> int:
    """AST and Tree-sitter both provide zero-based UTF-8 byte offsets."""
    if line.isascii():
        return byte_offset + 1
    return len(line.encode()[:byte_offset].decode(errors="replace")) + 1


@dataclass
class Trace:
    source: Evidence
    kind: str
    steps: list[Evidence] = field(default_factory=list)
    inferred: bool = False


def symbol(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return symbol(node.value) + "." + node.attr
    return ""


class Tracker:
    def __init__(
        self, name: str, text: str, report: Report, exports: dict[str, Trace]
    ) -> None:
        self.name = name
        self.lines = text.split("\n")
        self.report = report
        self.exports = exports
        self.bindings: dict[str, str] = {}
        self.values: dict[str, Trace] = {}

    def ev(self, node: ast.expr, indicator: str) -> Evidence:
        line = self.lines[node.lineno - 1].rstrip("\r")
        return Evidence(
            file=self.name,
            line=node.lineno,
            column=source_column(line, node.col_offset),
            digest=hashlib.sha256(line.encode()).hexdigest(),
            indicator=indicator,
        )

    def resolve(self, node: ast.AST) -> str:
        name, sep, rest = symbol(node).partition(".")
        return self.bindings.get(name, "?") + sep + rest

    def trace(self, node: ast.expr) -> Trace | None:
        if isinstance(node, ast.Name):
            return self.values.get(node.id)
        if isinstance(node, ast.Subscript) and self.resolve(node.value) == "os.environ":
            return Trace(self.ev(node, "environment read"), "Environment variable")
        if not isinstance(node, ast.Call):
            return None
        fn = self.resolve(node.func)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "encode",
            "decode",
        }:
            prev = self.trace(node.func.value)
            if prev:
                return Trace(
                    prev.source,
                    prev.kind,
                    [*prev.steps, self.ev(node, node.func.attr)],
                    prev.inferred,
                )
        if fn in {"os.getenv", "os.environ.get"}:
            return Trace(self.ev(node, "environment read"), "Environment variable")
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "read",
            "read_text",
            "read_bytes",
        }:
            receiver = node.func.value
            if (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Attribute)
                and receiver.func.attr == "expanduser"
            ):
                receiver = receiver.func.value
            if (
                isinstance(receiver, ast.Call)
                and receiver.args
                and (
                    self.resolve(receiver.func) == "pathlib.Path"
                    or isinstance(receiver.func, ast.Name)
                    and receiver.func.id == "open"
                    and "open" not in self.bindings
                )
            ):
                arg = receiver.args[0]
                if (
                    isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and credential_path(arg.value)
                ):
                    return Trace(
                        self.ev(node, "credential file read"), "Credential file"
                    )
        if fn in self.exports and not node.args and not node.keywords:
            src = self.exports[fn]
            return Trace(
                src.source,
                src.kind,
                [*src.steps, self.ev(node, "imported function return")],
                True,
            )
        if fn in {"base64.b64encode", "json.dumps"} and node.args:
            prev = self.trace(node.args[0])
            if prev:
                return Trace(
                    prev.source,
                    prev.kind,
                    [*prev.steps, self.ev(node, fn)],
                    prev.inferred,
                )
        return None

    def sink(self, node: ast.Call) -> None:
        fn = self.resolve(node.func)
        if fn not in {"requests.post", "requests.put", "httpx.post", "httpx.put"}:
            return
        payload = [
            k.value
            for k in node.keywords
            if k.arg in {"json", "data", "content", "files"}
        ]
        if fn.startswith("requests."):
            payload.extend(node.args[1:2])
        for expr in payload:
            trace = self.trace(expr)
            if trace is None:
                continue
            ev = self.ev(node, fn)
            url = (
                node.args[0]
                if node.args
                else next((k.value for k in node.keywords if k.arg == "url"), None)
            )
            domain = "Unknown"
            if isinstance(url, ast.Constant) and isinstance(url.value, str):
                try:
                    domain = urlsplit(url.value).hostname or domain
                except ValueError:
                    pass
            self.report.flows.append(
                Flow(
                    source=trace.source,
                    sink=ev,
                    data_type=trace.kind,
                    transformations=[e.indicator for e in trace.steps],
                    destination=domain,
                    status="inferred" if trace.inferred else "verified",
                    confidence="MEDIUM" if trace.inferred else "HIGH",
                    supporting_evidence=trace.steps,
                )
            )
            self.report.findings.append(
                Finding(
                    id="RA-FLOW",
                    category="Data Exfiltration",
                    severity="HIGH",
                    confidence="MEDIUM" if trace.inferred else "HIGH",
                    title="Sensitive value used as HTTP request body",
                    evidence=ev,
                    supporting_evidence=[trace.source, *trace.steps],
                    verified=not trace.inferred,
                    verification="PARTIAL_PATH"
                    if trace.inferred
                    else "STATIC_PATH_VERIFIED",
                    classification_basis="Python AST links a sensitive source to an HTTP payload.",
                    analysis_limit="Imported return inferred from the AST."
                    if trace.inferred
                    else "Static data use does not establish runtime execution, authorization or intent.",
                    recommendation="Verify the destination, payload necessity and user consent.",
                )
            )

    def run(
        self, body: list[ast.stmt], module: str = "", collect: bool = False
    ) -> None:
        for st in body:
            if isinstance(st, ast.Import):
                for alias in st.names:
                    self.values.pop(alias.asname or alias.name, None)
                    self.bindings[alias.asname or alias.name] = alias.name
            elif isinstance(st, ast.ImportFrom) and not st.level:
                for alias in st.names:
                    self.values.pop(alias.asname or alias.name, None)
                    self.bindings[alias.asname or alias.name] = (
                        f"{st.module}.{alias.name}"
                    )
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    collect
                    and len(st.body) == 1
                    and not st.decorator_list
                    and isinstance(st.body[0], ast.Return)
                    and st.body[0].value
                ):
                    trace = self.trace(st.body[0].value)
                    if trace:
                        self.exports[module + "." + st.name] = trace
                if not collect:
                    old_bindings, old_values = self.bindings, self.values
                    self.bindings = dict(old_bindings)
                    for arg in (
                        *st.args.args,
                        *st.args.kwonlyargs,
                        *st.args.posonlyargs,
                    ):
                        self.bindings[arg.arg] = "?"
                    self.values = {}
                    self.run(st.body)
                    self.bindings, self.values = old_bindings, old_values
                self.bindings[st.name] = "?"
            elif isinstance(st, ast.Assign):
                trace = self.trace(st.value)
                if isinstance(st.value, ast.Call) and not collect:
                    self.sink(st.value)
                for target in st.targets:
                    if isinstance(target, ast.Name):
                        self.bindings[target.id] = "?"
                        self.values.pop(target.id, None)
                        if trace:
                            self.values[target.id] = trace
                    else:
                        self.values.clear()
            elif isinstance(st, (ast.Expr, ast.Return)):
                if isinstance(st.value, ast.Call) and not collect:
                    self.sink(st.value)
                if isinstance(st, ast.Return):
                    break
            else:
                self.values.clear()
                # Control flow or unmodeled assignments invalidate known bindings.
                for n in ast.walk(st):
                    if isinstance(n, ast.Name) and isinstance(
                        n.ctx, (ast.Store, ast.Del)
                    ):
                        self.bindings[n.id] = "?"
                if isinstance(st, (ast.Raise, ast.Break, ast.Continue)):
                    break


def analyze_flows(
    s: Snapshot, trees: dict[str, ast.Module], r: Report, deep: bool
) -> None:
    exports: dict[str, Trace] = {}
    if deep:
        for name, tree in trees.items():
            Tracker(name, s.files[name], r, exports).run(
                tree.body, module=name[:-3].replace("/", "."), collect=True
            )
    for name, tree in trees.items():
        Tracker(name, s.files[name], r, exports).run(tree.body)
    linked = {(f.source.file, f.source.line) for f in r.flows}
    for finding in r.findings:
        e = finding.evidence
        if finding.id in {"RA-CRED", "RA-ENV"} and (e.file, e.line) not in linked:
            r.flows.append(
                Flow(
                    source=e,
                    lexical_only=True,
                    data_type=e.indicator,
                    status="untraceable",
                    confidence="UNVERIFIED",
                )
            )
