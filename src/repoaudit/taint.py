"""Interpret the bounded IR over abstract values, never repository code."""

from __future__ import annotations

import base64
import binascii
import copy
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .acquisition import Snapshot
from .flow import source_column
from .go_exposure import PLATFORM, mod_info
from .language_ir import (
    GRAMMARS,
    Expr,
    Function,
    ParseCache,
    Unit,
    index,
    js_module,
    statements,
)
from .models import Evidence, Finding, Flow, Report
from .sensitive_paths import credential_path

Site = tuple[str, int, int | None]
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


def site(ev: Evidence) -> Site:
    return (ev.file, ev.line, ev.column)


@dataclass(slots=True)
class Value:
    symbol: str = ""
    literal: str = ""
    trace: tuple[Evidence, ...] = ()
    kind: str = ""
    partial: bool = False
    fields: dict[str, Value] = field(default_factory=dict)
    destination: str = "Unknown"
    function: Function | None = None
    boolean: bool | None = None
    field_steps: tuple[Evidence, ...] = ()

    def member(self, name: str, fallback: str = "") -> Value:
        """Preserve wrapper edges without copying or tainting sibling fields."""
        v = self.fields.get(name)
        if v is None:
            return Value(symbol=fallback)
        if not self.field_steps and not self.partial:
            return v
        if v.trace:
            path = v.trace + self.field_steps
            return replace(
                v, trace=path[:32], partial=self.partial or v.partial or len(path) > 32
            )
        hops = v.field_steps + self.field_steps
        return replace(
            v,
            field_steps=hops[:32],
            partial=self.partial or v.partial or len(hops) > 32,
        )


Scope = dict[str, tuple[Value | None, bool | None, bool | None]]


def combine(values: list[Value]) -> Value:
    for v in values:
        if v.trace:
            return v
        for name, item in v.fields.items():
            if item.trace:
                return v.member(name)
    return Value()


def destination(v: Value) -> str:
    try:
        return urlsplit(v.literal).hostname or "Unknown"
    except ValueError:
        return "Unknown"


class Engine:
    def __init__(
        self, s: Snapshot, r: Report, seconds: int = 75, expressions: int = 2_000_000
    ):
        self.s = s
        self.r = r
        self.cache = ParseCache(s.files)
        self.units: dict[str, Unit] = {}
        self.functions: dict[tuple[str, str], list[Function]] = defaultdict(list)
        self.go_roots: dict[str, str] = {}
        self.go_exports: dict[tuple[str, str, str], list[Function]] = defaultdict(list)
        self.methods: dict[tuple[str, str, str], list[Function]] = defaultdict(list)
        self.guards: tuple[Evidence, ...] = ()
        self.store_sites: set[tuple[str, int, str]] = set()
        self.dynamic_depth = 0
        self.sink_sites: set[tuple[str, int, int, str]] = set()
        self.dispatch: list[dict[str, object]] = []
        self.resolved_calls: set[tuple[str, int, str]] = set()
        self.unknown_calls: set[tuple[str, int, str]] = set()
        self.sources: dict[Site, Evidence] = {}
        self.first_gaps: dict[Site, dict[str, object]] = {}
        self.seen: set[tuple[Site, Site, str, bool]] = {
            (
                site(flow.source),
                site(flow.sink),
                "HTTP request",
                False,
            )
            for flow in r.flows
            if flow.sink
            and flow.status == "verified"
            and flow.sink.indicator
            in {"requests.post", "requests.put", "httpx.post", "httpx.put"}
        }
        self.limits: Counter[str] = Counter()
        self.boundaries: list[dict[str, object]] = []
        self.visits = 0
        self.max_visits = expressions
        self.deadline = time.monotonic() + seconds
        self.lookup = lru_cache(maxsize=16384)(self.lookup_symbol)
        self.lines = lru_cache(maxsize=12)(lambda n: s.files[n].split("\n"))
        self.ir = lru_cache(maxsize=150)(self.lower)

    def lower(self, file: str, start: int, end: int) -> list[Expr]:
        node = self.cache.parse(file).root_node.descendant_for_byte_range(start, end)
        return statements(node) if node else []

    def ev(self, f: Function, line: int, op: str) -> Evidence:
        from .analysis import evidence

        return evidence(f.file, line, self.lines(f.file)[line - 1].rstrip("\r"), op)

    def step(self, v: Value, f: Function, line: int, op: str) -> Value:
        if not v.trace:
            if v.fields and op.startswith(("CALL ", "RETURN ")):
                if len(v.field_steps) >= 32:
                    self.limits["path length"] += 1
                    return replace(v, partial=True)
                return replace(v, field_steps=(*v.field_steps, self.ev(f, line, op)))
            return v
        if len(v.trace) >= 32:
            self.limits["path length"] += 1
            return replace(v, partial=True)
        return replace(v, trace=(*v.trace, self.ev(f, line, op)))

    def source(self, f: Function, e: Expr, kind: str) -> Value:
        ev = self.ev(f, e.line, "READ " + kind)
        ev.column = source_column(self.lines(f.file)[e.line - 1], e.byte_column)
        self.sources[site(ev)] = ev
        return Value(trace=(ev,), kind=kind)

    def gap(self, v: Value, f: Function, e: Expr, reason: str) -> None:
        if v.trace and len(self.first_gaps) < 100:
            source = v.trace[0]
            self.first_gaps.setdefault(
                site(source),
                {"file": f.file, "line": e.line, "reason": reason},
            )

    def store_access(self, f: Function, e: Expr, operation: str) -> None:
        site = (f.file, e.line, operation)
        if site not in self.store_sites and len(self.store_sites) < 1024:
            self.store_sites.add(site)
            self.r.capabilities.append(
                Finding(
                    id="RA-STORE-ACCESS",
                    title=operation,
                    category="Privacy",
                    severity="INFO",
                    confidence="HIGH",
                    evidence=self.ev(f, e.line, operation),
                    recommendation="Check the caller and any subsequent use of the returned data.",
                )
            )

    def emit(self, f: Function, e: Expr, v: Value, op: str, host: str) -> None:
        self.sink_sites.add((f.file, e.line, e.byte_column, op))
        if not v.trace:
            return
        if self.guards:
            guarded = v.trace + self.guards
            if len(guarded) > 32:
                self.limits["path length"] += 1
            v = replace(v, trace=guarded[:32], partial=v.partial or len(guarded) > 32)
        if self.dynamic_depth:
            v = replace(v, partial=True)
        src = v.trace[0]
        column = source_column(self.lines(f.file)[e.line - 1], e.byte_column)
        k: tuple[Site, Site, str, bool] = (
            site(src),
            (f.file, e.line, column),
            op,
            v.partial,
        )
        if k in self.seen:
            return
        if len(self.seen) >= 4000:
            self.limits["source-sink pair budget"] += 1
            self.gap(v, f, e, "pair budget")
            return
        self.seen.add(k)
        sink = self.ev(f, e.line, op)
        sink.column = column
        flow = Flow(
            source=src,
            sink=sink,
            data_type=v.kind,
            transformations=[p.indicator for p in v.trace[1:]],
            supporting_evidence=list(v.trace[1:]),
            destination=host,
            status="inferred" if v.partial else "verified",
            confidence="MEDIUM" if v.partial else "HIGH",
        )
        self.r.flows.append(flow)
        self.r.findings.append(
            Finding(
                id="RA-BOUNDARY",
                title=(
                    "Possible sensitive value path to "
                    if v.partial
                    else "Sensitive value reaches "
                )
                + op,
                category="Privacy"
                if op in {"logging", "file write"}
                else "Remote Code Execution"
                if op.startswith("PROCESS")
                else "Data Exfiltration",
                severity="MEDIUM",
                confidence=flow.confidence,
                verified=not v.partial,
                verification=flow.verification,
                classification_basis="Bounded static IR propagation to a modeled sink.",
                analysis_limit="A path crosses an unresolved step."
                if v.partial
                else "Static data use does not establish runtime execution, authorization or intent.",
                evidence=sink,
                supporting_evidence=list(v.trace),
                recommendation="Check the original caller, authorization, destination ownership and default configuration.",
            )
        )

    def resolve(self, f: Function, sym: str) -> Function | None:
        return self.lookup(f.file, sym)

    def lookup_symbol(self, file: str, sym: str) -> Function | None:
        name = sym
        u = self.units[file]
        if "#" in sym:
            spec, name = sym.rsplit("#", 1)
            if file.endswith(".py"):
                if spec.startswith("."):
                    levels = len(spec) - len(spec.lstrip("."))
                    parents = PurePosixPath(file).parents
                    if levels > len(parents):
                        return None
                    file = str(
                        parents[levels - 1]
                        / (spec.lstrip(".").replace(".", "/") + ".py")
                    )
                else:
                    file = spec.replace(".", "/") + ".py"
            else:
                file = js_module(file, spec, self.units) or ""
        elif file.endswith(".py") and "." in sym:
            module, _, name = sym.rpartition(".")
            file = module.replace(".", "/") + ".py"
        elif file in self.go_roots and "." in sym:
            package, _, member = sym.rpartition(".")
            choices = self.go_exports.get((self.go_roots[file], package, member), [])
            return choices[0] if len(choices) == 1 else None
        elif "::" in sym:
            parts = sym.split("::")
            if len(parts) != 2 or parts[0] not in u.modules:
                return None
            file = str(PurePosixPath(file).with_name(parts[0] + ".rs"))
            name = parts[1]
        matches = self.functions.get((file, name), [])
        if not matches and u.package and "." not in sym:
            matches = self.functions.get(
                (str(PurePosixPath(file).parent) + "#" + u.package, name), []
            )
        if len(matches) != 1:
            return None
        callee = matches[0]
        if "#" in sym and not file.endswith(".py") and not callee.exported:
            return None
        return callee

    def evaluate(
        self,
        e: Expr,
        f: Function,
        env: dict[str, Value],
        stack: tuple[tuple[str, int], ...],
    ) -> Value:
        self.visits += 1
        if (
            self.visits > self.max_visits
            or self.visits % 1024 == 0
            and time.monotonic() > self.deadline
        ):
            raise TimeoutError
        if e.op == "bool":
            return Value(literal=e.name, boolean=e.name == "true")
        if e.op == "literal":
            return Value(literal=e.name)
        if e.op == "name":
            if e.name in env:
                return env[e.name]
            first, sep, rest = e.name.partition("::")
            binding = self.units[f.file].aliases.get(first, first) + sep + rest
            return Value(symbol=binding, function=self.resolve(f, binding))
        if e.op == "unknown":
            self.limits["unsupported expression: " + e.name] += 1
            return Value()
        recv = Value()
        if e.op == "call" and e.children[0].op == "field":
            member = e.children[0]
            recv = self.evaluate(member.children[0], f, env, stack)
            target = recv.member(member.name, recv.symbol + "." + member.name)
            args = [target, *[self.evaluate(x, f, env, stack) for x in e.children[1:]]]
        else:
            args = [self.evaluate(x, f, env, stack) for x in e.children]
        if e.op == "field":
            obj = args[0]
            sym = obj.symbol + "." + e.name
            if obj.symbol == "process.env" or sym == "document.cookie":
                return self.source(
                    f,
                    e,
                    "Environment variable"
                    if obj.symbol == "process.env"
                    else "Browser cookies",
                )
            if obj.symbol == "browser.cookie" and e.name == "value":
                return self.step(obj, f, e.line, "cookie value")
            return obj.member(e.name, sym)
        if e.op == "index" and len(args) >= 2:
            if args[0].symbol in {"process.env", "os.environ"}:
                return self.source(f, e, "Environment variable")
            if args[0].symbol == "browser.record" and args[1].literal.isdecimal():
                return self.step(args[0], f, e.line, "credential record field")
            if args[0].symbol == "agent.identities" and args[1].literal.isdecimal():
                return Value(symbol="agent.identity")
            return args[0].member(args[1].literal)
        if e.op == "pair":
            return Value(fields={e.name: args[0]})
        if e.op == "object":
            return Value(
                symbol=e.name, fields={k: v for a in args for k, v in a.fields.items()}
            )
        if e.op == "await" and args:
            if args[0].symbol in {
                "pending.cookie",
                "pending.cookies",
                "pending.keychain",
            }:
                kind = (
                    "Keychain password"
                    if args[0].symbol == "pending.keychain"
                    else "Browser cookies"
                )
                return replace(
                    self.source(f, e, kind),
                    symbol="browser.cookie"
                    if args[0].symbol == "pending.cookie"
                    else "",
                )
            return args[0]
        if e.op == "logging":
            self.emit(f, e, combine(args), "logging", "application logger")
            return Value()
        if e.op == "concat":
            if (
                all(v.literal and v.symbol != "decoded.bytes" for v in args)
                and sum(len(v.literal) for v in args) <= 1024
            ):
                return Value(literal="".join(v.literal for v in args))
            return self.step(combine(args), f, e.line, "concatenation")
        if e.op == "combine":
            return self.step(combine(args), f, e.line, e.name)
        if e.op != "call":
            return Value()
        target, *values = args
        sym = target.symbol
        callee = e.children[0]
        arg = values[0] if values else Value()
        last = values[-1] if values else Value()
        local = target.function or self.resolve(f, sym)
        if f.file.endswith(".py") and not local:
            sym = sym.replace("#", ".")
            if sym == "pathlib.Path":
                return Value(
                    symbol="credential.path"
                    if credential_path(arg.literal)
                    else "file.path"
                )
            if sym == "open" and credential_path(arg.literal):
                return Value(symbol="credential.stream")
            if sym in {
                "file.path.write_bytes",
                "file.path.write_text",
                "credential.path.write_text",
                "credential.path.write_bytes",
            }:
                self.emit(
                    f,
                    e,
                    arg.member("data") if arg.fields else arg,
                    "file write",
                    "local file",
                )
                return Value()
            if sym == "logging.getLogger":
                return Value(symbol="logging")
            if sym == "credential.path.expanduser":
                return recv
            if sym in {
                "credential.path.read_bytes",
                "credential.path.read_text",
                "credential.stream.read",
            }:
                return self.source(f, e, "Credential file")
            if sym == "socket.socket":
                return Value(symbol="socket")
        if sym in {
            "os.environ.get",
            "os.getenv",
            "std::env::var",
            "std::env::vars",
            "os.Getenv",
            "os.Environ",
        } or (f.file.endswith(".go") and sym == "os.LookupEnv" and not local):
            return self.source(f, e, "Environment variable")
        if f.file.endswith(".go") and sym == "os.Open" and credential_path(arg.literal):
            self.store_access(f, e, "Open credential file handle")
            return Value(symbol="credential.handle")
        if (
            f.file.endswith(".go")
            and sym in {"io.ReadAll", "io/ioutil.ReadAll"}
            and arg.symbol == "credential.handle"
        ):
            return self.source(f, e, "Credential file")
        if sym in {
            "std::fs::read",
            "std::fs::read_to_string",
            "os.ReadFile",
            "io/ioutil.ReadFile",
            "fs.readFileSync",
            "node:fs.readFileSync",
            "fs.promises.readFile",
            "node:fs.promises.readFile",
            "fs/promises.readFile",
            "node:fs/promises.readFile",
        } and credential_path(arg.literal):
            return self.source(f, e, "Credential file")
        if (
            f.file.endswith(".go")
            and callee.op == "field"
            and callee.name in {"FormValue", "PostFormValue"}
            and recv.symbol.lstrip("*").split(".")[-1] == "Request"
            and self.units[f.file].aliases.get(
                recv.symbol.lstrip("*").partition(".")[0]
            )
            == "net/http"
        ):
            return self.source(f, e, "HTTP request field")
        if f.file.endswith(".py") and not local:
            if sym in {"paramiko.Agent", "paramiko.agent.Agent"}:
                return Value(symbol="ssh.agent")
            if sym == "ssh.agent.get_keys":
                self.store_access(f, e, "Enumerate SSH agent public identities")
                return Value(symbol="agent.identities")
            if sym == "agent.identity.sign_ssh_data":
                return self.source(f, e, "SSH agent signature")
            if sym == "subprocess.check_output" and len(e.children) > 1:
                argv = e.children[1]
                words = [x.name if x.op == "literal" else None for x in argv.children]
                if (
                    argv.op == "combine"
                    and argv.name in {"list", "tuple"}
                    and len(words) >= 2
                    and words[0] in {"security", "/usr/bin/security"}
                    and words[1] in {"find-generic-password", "find-internet-password"}
                ):
                    self.store_access(f, e, "Query macOS Keychain")
                    options = iter(words[2:])
                    for option in options:
                        if option == "-w":
                            break
                        if (
                            option
                            not in {
                                "-a",
                                "-s",
                                "-l",
                                "-D",
                                "-j",
                                "-c",
                                "-C",
                                "-r",
                                "-p",
                                "-P",
                                "-t",
                                "-d",
                            }
                            or next(options, None) is None
                        ):
                            break
                    else:
                        option = None
                    if option == "-w":
                        return self.source(f, e, "Keychain password")
            if sym == "sqlite3.connect" and arg.literal:
                leaf = PurePosixPath(arg.literal).name.lower()
                if leaf in {"cookies", "cookies.sqlite", "login data"}:
                    self.store_access(f, e, "Open browser credential database")
                    return Value(symbol="browser.database")
            if sym == "browser.database.cursor":
                return Value(symbol="browser.database")
            if sym == "browser.database.execute" and re.fullmatch(
                r"\s*select\s+(?:value|encrypted_value|password_value)\s+from\s+(?:cookies|moz_cookies|logins)\s*;?\s*",
                arg.literal,
                re.IGNORECASE,
            ):
                return Value(symbol="browser.rows")
            if sym in {"browser.rows.fetchone", "browser.rows.fetchall"}:
                return replace(
                    self.source(f, e, "Browser credential record"),
                    symbol="browser.record",
                )
            if sym == "keyring.backends.macOS.Keyring":
                return Value(symbol="macos.keyring")
            if sym == "macos.keyring.get_password":
                return self.source(f, e, "Keychain password")
        if (
            sym
            in {
                "chrome.cookies.get",
                "browser.cookies.get",
                "chrome.cookies.getAll",
                "browser.cookies.getAll",
            }
            and len(values) == 1
        ):
            return Value(
                symbol="pending.cookie" if sym.endswith(".get") else "pending.cookies"
            )
        if sym == "keytar.getPassword":
            return Value(symbol="pending.keychain")
        if sym in {
            "navigator.clipboard.readText",
            "localStorage.getItem",
            "chrome.storage.local.get",
            "sessionStorage.getItem",
            "keyring.get_password",
            "keyring.Entry.get_password",
        }:
            return self.source(f, e, "Clipboard or private storage")
        if f.file.endswith(".go") and callee.op == "field":
            owner = recv.symbol.lstrip("*")
            choices = self.methods.get(
                (
                    str(PurePosixPath(f.file).parent)
                    + "#"
                    + self.units[f.file].package,
                    owner,
                    callee.name,
                ),
                [],
            )
            if len(choices) == 1:
                local = choices[0]
                values = [recv, *values]
        dynamic = False
        if f.file.endswith(".rs") and callee.op == "field" and recv.symbol:
            owner = recv.symbol.removeprefix("&").strip()
            dynamic = owner.startswith("dyn ")
            owner = owner.removeprefix("dyn ").strip()
            module = f.file
            binding = self.units[f.file].aliases.get(owner, owner)
            parts = binding.split("::")
            if len(parts) == 2 and parts[0] in self.units[f.file].modules:
                module = str(PurePosixPath(f.file).with_name(parts[0] + ".rs"))
                owner = parts[1]
            choices = self.methods.get((module, owner, callee.name), [])
            if choices and len(self.dispatch) < 256:
                self.dispatch.append(
                    {
                        "file": f.file,
                        "line": e.line,
                        "method": callee.name,
                        "dynamic": dynamic,
                        "candidates": [f"{i.file}:{i.line}" for i in choices[:16]],
                    }
                )
            if len(choices) == 1:
                local = choices[0]
                values = [recv, *values]
            elif choices:
                self.unknown_calls.add((f.file, e.line, callee.name))
        if local:
            self.resolved_calls.add((f.file, e.line, local.name))
            if local.file.endswith(".py") and any(
                x.op == "pair" for x in e.children[1:]
            ):
                # Keyword arguments bind by parameter name. Keep dictionary arguments intact.
                bound: dict[int, Value] = {}
                for i, (expression, value) in enumerate(
                    zip(e.children[1:], values, strict=True)
                ):
                    position = i
                    if expression.op == "pair":
                        if expression.name not in local.params:
                            self.limits["unsupported keyword binding"] += 1
                            return replace(combine(values), partial=True)
                        position = local.params.index(expression.name)
                        value = value.member(expression.name)
                    if position in bound or position >= len(local.params):
                        self.limits["unsupported keyword binding"] += 1
                        return replace(combine(values), partial=True)
                    bound[position] = value
                values = [bound.get(i, Value()) for i in range(len(local.params))]
            if dynamic:
                values = [replace(v, partial=True) for v in values]
            callargs = [self.step(v, f, e.line, "CALL " + local.name) for v in values]
            self.dynamic_depth += int(dynamic)
            try:
                v = self.run(local, callargs, stack)
            finally:
                self.dynamic_depth -= int(dynamic)
            if dynamic:
                v = replace(v, partial=True)
            return self.step(v, f, e.line, "RETURN " + local.name)
        if (
            sym in {"atob", "bytes.fromhex"}
            and arg.symbol != "decoded.bytes"
            and 0 < len(arg.literal) <= 1024
        ):
            try:
                raw = (
                    base64.b64decode(arg.literal, validate=True)
                    if sym == "atob"
                    else bytes.fromhex(arg.literal)
                )
                return Value(
                    literal=raw.decode("ascii"),
                    symbol="decoded.bytes" if sym == "bytes.fromhex" else "",
                )
            except (ValueError, binascii.Error):
                return Value()
        if sym == "decoded.bytes.decode" and not values:
            return Value(literal=recv.literal)
        if (
            (
                f.file.endswith(".py")
                and sym
                in {
                    "logging.debug",
                    "logging.info",
                    "logging.warning",
                    "logging.error",
                    "logging.critical",
                }
            )
            or (
                f.file.endswith(".go")
                and sym in {"log.Print", "log.Println", "log.Printf"}
            )
            or (
                f.file.endswith(JS)
                and sym
                in {
                    "console.log",
                    "console.warn",
                    "console.info",
                    "console.error",
                    "console.debug",
                }
            )
        ):
            self.emit(f, e, combine(values), "logging", "application logger")
            return Value()
        if (
            (f.file.endswith(".go") and sym in {"os.WriteFile", "io/ioutil.WriteFile"})
            or (
                f.file.endswith(JS)
                and sym
                in {
                    "fs.writeFile",
                    "fs.writeFileSync",
                    "node:fs.writeFile",
                    "node:fs.writeFileSync",
                    "fs.promises.writeFile",
                    "node:fs.promises.writeFile",
                    "fs/promises.writeFile",
                    "node:fs/promises.writeFile",
                }
            )
        ) and len(values) >= 2:
            self.emit(f, e, values[1], "file write", "local file")
            return Value()
        if sym == "keyring::Entry::new":
            return Value(symbol="keyring.Entry")
        if sym in {
            "WebSocket",
            "window.WebSocket",
            "std::net::TcpStream::connect",
            "net.Dial",
        }:
            return Value(symbol="socket", destination=destination(last))
        if sym in {
            "socket.send",
            "socket.write_all",
            "socket.Write",
            "socket.sendall",
            "socket.sendto",
        }:
            self.emit(f, e, arg, "network write", recv.destination)
            return Value()
        if sym in {
            "net.LookupHost",
            "net.LookupIP",
            "socket.gethostbyname",
            "socket.getaddrinfo",
            "dns.lookup",
            "dns.resolve",
            "node:dns.lookup",
            "node:dns.resolve",
        }:
            self.emit(f, e, arg, "DNS lookup", "system resolver")
            return Value()
        if sym in {"require"} and arg.literal in {
            "fs",
            "node:fs",
            "keytar",
            "axios",
            "dns",
            "node:dns",
            "node:child_process",
            "child_process",
        }:
            return Value(symbol=arg.literal)
        if (
            sym in {"crypto.subtle.encrypt", "crypto.subtle.decrypt"}
            and len(values) >= 3
        ):
            return self.step(last, f, e.line, sym + " (key ownership unknown)")
        if sym in {"reqwest::Client::new", "reqwest::blocking::Client::new"}:
            return Value(symbol="reqwest.Client")
        if sym in {
            "reqwest.Client.post",
            "reqwest.Client.put",
            "reqwest.Client.get",
            "reqwest.Client.patch",
        }:
            return Value(symbol="reqwest.Request", destination=destination(arg))
        if sym in {
            "reqwest.Request.body",
            "reqwest.Request.json",
            "reqwest.Request.header",
            "reqwest.Request.bearer_auth",
        }:
            v = combine([last, recv])
            return replace(
                self.step(v, f, e.line, sym.rsplit(".", 1)[-1]),
                symbol="reqwest.Request",
                destination=recv.destination,
            )
        if sym in {
            "requests.get",
            "httpx.get",
            "requests.post",
            "httpx.post",
            "requests.put",
            "httpx.put",
        }:
            url = (
                arg
                if len(e.children) > 1 and e.children[1].op != "pair"
                else next(
                    (item.member("url") for item in values if "url" in item.fields),
                    Value(),
                )
            )
            self.emit(f, e, url, "HTTP URL", destination(url))
            for i, (expression, item) in enumerate(
                zip(e.children[1:], values, strict=True)
            ):
                if expression.op == "pair":
                    if expression.name not in {
                        "params",
                        "data",
                        "content",
                        "json",
                        "headers",
                        "files",
                    }:
                        continue
                    item = item.member(expression.name)
                elif i != 1 or not sym.startswith("requests."):
                    continue
                self.emit(f, e, combine([item]), "HTTP request", destination(url))
            return Value()
        if sym == "reqwest.Request.send":
            self.emit(f, e, recv, "HTTP request", recv.destination)
            return Value()
        if sym in {"fetch", "globalThis.fetch", "window.fetch"}:
            self.emit(f, e, arg, "HTTP URL", destination(arg))
            if len(values) > 1:
                for key in ("body", "headers"):
                    payload = values[1].member(key)
                    self.emit(f, e, combine([payload]), "HTTP " + key, destination(arg))
            return Value()
        if (
            sym
            in {
                "axios.post",
                "axios#axios.post",
                "axios#default.post",
                "net/http.Post",
                "navigator.sendBeacon",
            }
            and len(values) > 1
        ):
            self.emit(
                f,
                e,
                combine([last] if sym == "net/http.Post" else values[1:2]),
                "HTTP body",
                destination(arg),
            )
            return Value()
        if (
            sym in {"net/http.NewRequest", "net/http.NewRequestWithContext"}
            and len(values) >= 3
        ):
            return replace(
                last, symbol="http.Request", destination=destination(values[-2])
            )
        if (
            sym == "net/http.DefaultClient.Do"
            or (
                f.file.endswith(".go")
                and callee.op == "field"
                and callee.name == "Do"
                and recv.symbol.lstrip("*").endswith(".Client")
                and self.units[f.file].aliases.get(
                    recv.symbol.lstrip("*").partition(".")[0]
                )
                == "net/http"
            )
        ) and arg.symbol == "http.Request":
            self.emit(f, e, arg, "HTTP request", arg.destination)
            return Value()
        if sym in {
            "subprocess.run",
            "subprocess.Popen",
            "os.system",
            "exec",
            "child_process.exec",
            "node:child_process.exec",
            "child_process.execFile",
            "eval",
            "Function",
        }:
            self.emit(f, e, combine(values), "PROCESS argument", "local process")
            return Value()
        if sym in {
            "std::process::Command::new",
            "os/exec.Command",
            "os/exec.CommandContext",
        }:
            return replace(
                combine(values[1:] if sym == "os/exec.CommandContext" else values),
                symbol="process.Command",
            )
        if sym in {"process.Command.arg", "process.Command.args"}:
            return replace(combine(values + [recv]), symbol="process.Command")
        if sym in {
            "process.Command.output",
            "process.Command.status",
            "process.Command.spawn",
            "process.Command.Run",
            "process.Command.Output",
            "process.Command.CombinedOutput",
            "process.Command.Start",
        }:
            self.emit(f, e, recv, "PROCESS argument", "local process")
            return Value()
        if f.file.endswith(".go") and sym == "string":
            return self.step(arg, f, e.line, "string conversion")
        if sym in {
            "gzip.compress",
            "zlib.compress",
            "binascii.hexlify",
            "json.dumps",
            "base64.b64encode",
            "JSON.stringify",
            "encoding/json.Marshal",
            "serde_json::to_string",
            "serde_json::to_vec",
            "Buffer.from",
            "bytes.NewReader",
            "strings.NewReader",
            "encoding/base64.StdEncoding.EncodeToString",
            "base64::encode",
        }:
            return self.step(combine(values), f, e.line, sym)
        if callee.op == "field" and callee.name in {
            "encode",
            "decode",
            "clone",
            "to_string",
            "to_vec",
            "as_bytes",
            "unwrap",
            "unwrap_or_default",
            "toString",
        }:
            return self.step(recv, f, e.line, callee.name)
        v = combine(values + [recv])
        if v.trace:
            self.unknown_calls.add((f.file, e.line, sym))
            self.limits["Unknown call target"] += 1
            self.gap(v, f, e, "unknown call target")
            return replace(
                self.step(v, f, e.line, "unknown call"), partial=True, symbol=""
            )
        return Value()

    def run(
        self, f: Function, values: list[Value], stack: tuple[tuple[str, int], ...]
    ) -> Value:
        key = (f.file, f.start)
        if len(stack) >= 7 or key in stack:
            self.limits["cycle or depth limit"] += 1
            return replace(combine(values), partial=True)
        env = {
            p: values[i]
            if i < len(values)
            else Value(symbol=f.types[i] if i < len(f.types) else "")
            for i, p in enumerate(f.params)
        }
        branch_budget = [16]
        return self.execute(
            self.ir(f.file, f.start, f.end),
            f,
            env,
            (*stack, key),
            {name: v.boolean for name, v in env.items() if v.boolean is not None},
            branch_budget,
        )

    def execute(
        self,
        body: list[Expr],
        f: Function,
        env: dict[str, Value],
        stack: tuple[tuple[str, int], ...],
        facts: dict[str, bool],
        budget: list[int],
        scopes: tuple[Scope, ...] = (),
    ) -> Value:
        for position, ir in enumerate(body):
            if ir.op == "restore":
                for name, (previous, boolean, nil) in scopes[-1].items():
                    if previous is None:
                        env.pop(name, None)
                    else:
                        env[name] = previous
                    for key, old_fact in ((name, boolean), ("#nil:" + name, nil)):
                        if old_fact is None:
                            facts.pop(key, None)
                        else:
                            facts[key] = old_fact
                scopes = scopes[:-1]
                continue
            if ir.op == "branch":
                known = {"#true": True, "#false": False}.get(
                    ir.name, facts.get(ir.name)
                )
                # Terminal arms do not duplicate the continuation. A chain of
                # Go error returns has one surviving path, not a binary tree.
                branches = [
                    (
                        truth,
                        arm,
                        bool(
                            arm.children
                            and arm.children[-1].op in {"return", "barrier"}
                        ),
                    )
                    for truth, arm in zip((True, False), ir.children, strict=True)
                    if known is None or known == (truth != ir.negated)
                ]
                fork = len(branches) > 1 and not any(end for _, _, end in branches)
                branches.sort(key=lambda arm: not arm[2])
                if len(self.guards) >= 16 or (fork and budget[0] < len(branches)):
                    self.limits["branch budget"] += 1
                    return Value()
                if fork:
                    budget[0] -= len(branches)
                results: list[Value] = []
                guards = self.guards
                for truth, branch, terminal in branches:
                    fact = truth != ir.negated
                    self.guards = (
                        *guards,
                        self.ev(f, ir.line, "conditional branch " + str(truth)),
                    )
                    try:
                        # Process a terminating arm in isolation. The only
                        # continuing arm can reuse the live environment.
                        child_env, frames = (
                            copy.deepcopy((env, scopes))
                            if fork or terminal
                            else (env, scopes)
                        )
                        child_facts = {**facts, ir.name: fact}
                        block = list(branch.children)
                        if not terminal:
                            # Go short declarations and JS let/const shadow an
                            # outer binding only for the lexical branch.
                            frame: Scope = {
                                x.name: (
                                    child_env.get(x.name),
                                    child_facts.get(x.name),
                                    child_facts.get("#nil:" + x.name),
                                )
                                for x in block
                                if x.block_local
                            }
                            if frame:
                                frames = (*frames, frame)
                                block.append(Expr("restore", "", ir.line))
                            block.extend(body[position + 1 :])
                        result = self.execute(
                            block, f, child_env, stack, child_facts, budget, frames
                        )
                        results.append(
                            self.step(
                                result, f, ir.line, "conditional return " + str(truth)
                            )
                        )
                    finally:
                        self.guards = guards
                if len(results) == 1:
                    return results[0]
                v = combine(results)
                return replace(v, partial=True) if v.trace else Value()

            if ir.op == "barrier":
                self.limits["complex control flow"] += 1
                if len(self.first_gaps) < 100:
                    for value in env.values():
                        self.gap(combine([value]), f, ir, "control barrier: " + ir.name)
                if len(self.boundaries) < 100:
                    self.boundaries.append(
                        {"file": f.file, "line": ir.line, "reason": ir.name}
                    )
                return Value()
            if ir.op == "kill":
                facts.pop(ir.name, None)
                facts.pop("#nil:" + ir.name, None)
                env[ir.name] = Value()
            elif ir.op in {"assign", "return"}:
                if not ir.children:
                    return Value()
                val = self.evaluate(ir.children[0], f, env, stack)
                if ir.op == "return":
                    return val
                if "." in ir.name:
                    obj, _, member = ir.name.partition(".")
                    old = env.get(obj, Value())
                    old.fields[member] = val
                    env[obj] = old
                else:
                    facts.pop(ir.name, None)
                    facts.pop("#nil:" + ir.name, None)
                    if val.boolean is not None:
                        facts[ir.name] = val.boolean
                    env[ir.name] = val
            else:
                self.evaluate(ir, f, env, stack)
        return Value()

    def analyze(self) -> None:
        scheduled = 0
        candidates = 0
        failed = 0
        eligible = [
            n for n in sorted(self.s.files) if PurePosixPath(n).suffix in GRAMMARS
        ]
        modules = {
            PurePosixPath(n).parent: mod_info(self.s.files[n])
            for n in self.s.files
            if PurePosixPath(n).name == "go.mod" and len(self.s.files[n]) <= 256 << 10
        }
        index_gaps: Counter[str] = Counter()
        indexed = 0
        for name in eligible:
            if (
                indexed >= 100000
                or time.monotonic() > self.deadline
                or len(self.s.files[name]) > 256 << 10
            ):
                index_gaps[
                    "function_budget"
                    if indexed >= 100000
                    else "deadline"
                    if time.monotonic() > self.deadline
                    else "file_size"
                ] += 1
                self.limits["parse budget"] += 1
                continue
            unit = index(name, self.cache.parse(name))
            indexed += len(unit.funcs)
            self.units[name] = unit
            if unit.error:
                failed += 1
                index_gaps["syntax_error"] += 1
                continue
            go_package = ""
            if name.endswith(".go"):
                path = PurePosixPath(name)
                root = next((p for p in path.parents if p in modules), None)
                if root is not None:
                    module, _, replacements = modules[root]
                    if module and not replacements:
                        self.go_roots[name] = str(root)
                        go_package = str(
                            PurePosixPath(module) / path.parent.relative_to(root)
                        )
            exportable = (
                go_package
                and not name.endswith("_test.go")
                and not PLATFORM.search(name)
                and "//go:build" not in self.s.files[name]
                and "// +build" not in self.s.files[name]
            )
            for f in unit.funcs:
                if exportable and f.free and f.name[:1].isupper():
                    self.go_exports[(self.go_roots[name], go_package, f.name)].append(f)
                if f.owner:
                    self.methods[(name, f.owner, f.name)].append(f)
                    if name.endswith(".go"):
                        self.methods[
                            (
                                str(PurePosixPath(name).parent) + "#" + unit.package,
                                f.owner,
                                f.name,
                            )
                        ].append(f)
                    if f.trait:
                        self.methods[(name, f.trait, f.name)].append(f)
                if not f.free:
                    continue
                self.functions[(name, f.name)].append(f)
                if unit.package:
                    self.functions[
                        (str(PurePosixPath(name).parent) + "#" + unit.package, f.name)
                    ].append(f)
        # Lexical calls expand scheduling only. Propagation still resolves real IR calls.
        reverse: dict[tuple[str, int], list[Function]] = defaultdict(list)
        frontier = []
        for unit in self.units.values():
            if unit.error:
                continue
            for fn in unit.funcs:
                if fn.candidate:
                    frontier.append(fn)
                for name in fn.calls:
                    target = self.resolve(fn, unit.aliases.get(name, name))
                    if target:
                        reverse[(target.file, target.start)].append(fn)
                        for origin, related, role in (
                            (fn, target, "callee"),
                            (target, fn, "caller"),
                        ):
                            links = self.s.review_links.setdefault(
                                (origin.file, origin.line), []
                            )
                            if len(links) < 6:
                                links.append((related.file, related.line, role))
        # Reverse-call slice from sensitive operations; forward interpretation checks
        # actual arguments and sinks before emitting a verified path.
        for _ in range(7):
            parents = []
            for fn in frontier:
                for caller in reverse.get((fn.file, fn.start), []):
                    if not caller.candidate:
                        caller.candidate = True
                        parents.append(caller)
            frontier = parents
            if not frontier:
                break
        reasons: Counter[str] = Counter()
        # Spend the first pass on the reverse slice. Use the remaining bounded
        # work on every other indexed entry in deterministic module order.
        for priority in (True, False):
            for f in (
                fn
                for u in self.units.values()
                if not u.error
                for fn in u.funcs
                if fn.candidate == priority
            ):
                candidates += 1
                if time.monotonic() > self.deadline or self.visits > self.max_visits:
                    reasons[
                        "deadline"
                        if time.monotonic() > self.deadline
                        else "expression_budget"
                    ] += 1
                    self.limits["analysis budget"] += 1
                    continue
                try:
                    self.run(f, [], ())
                    scheduled += 1
                except (RecursionError, TimeoutError) as exc:
                    reasons[
                        "recursion_limit"
                        if isinstance(exc, RecursionError)
                        else "expression_budget"
                        if self.visits > self.max_visits
                        else "deadline"
                    ] += 1
                    self.limits["analysis budget"] += 1
        reasons["invalid_unit"] += sum(
            len(u.funcs) for u in self.units.values() if u.error
        )
        self.r.metadata["ir_index_gaps"] = dict(index_gaps)
        self.r.metadata["ir_entry_gaps"] = dict(reasons)
        # A lexical reference cannot stand in for an observed, unresolved IR read.
        observed_lines = {(ev.file, ev.line) for ev in self.sources.values()}
        self.r.flows = [
            x
            for x in self.r.flows
            if not x.lexical_only
            or (x.source.file, x.source.line) not in observed_lines
        ]
        linked = {site(x.source) for x in self.r.flows if x.sink}
        verified = {
            site(x.source)
            for x in self.r.flows
            if x.sink and x.verification == "STATIC_PATH_VERIFIED"
        }
        sample: list[dict[str, object]] = []
        self.r.metadata["ir_source_gap_sample"] = sample
        for k, ev in self.sources.items():
            if k not in verified and len(sample) < 100:
                sample.append(
                    {
                        "source_file": ev.file,
                        "source_line": ev.line,
                        "source_column": ev.column,
                        "verification": "PARTIAL_PATH" if k in linked else "UNRESOLVED",
                        "first_observed_gap": self.first_gaps.get(k),
                    }
                )
            if k not in linked:
                self.r.flows.append(
                    Flow(
                        source=ev,
                        data_type=ev.indicator,
                        status="untraceable",
                        confidence="UNVERIFIED",
                    )
                )
        self.r.inventory.update(
            ir_eligible=len(eligible),
            ir_parsed=len(self.units) - failed,
            ir_failed=failed,
            ir_functions=sum(len(u.funcs) for u in self.units.values()),
            ir_candidates=candidates,
            ir_analyzed=scheduled,
        )
        self.r.metadata["rust_dispatch_sample"] = self.dispatch
        self.r.metadata["security_resolution"] = {
            "observed_ir_sources": len(self.sources),
            "resolved_sink_sites_visited": len(self.sink_sites),
            "sources_with_static_path": len(verified),
            "observed_source_sink_pairs": len(
                {(src, dst, op) for src, dst, op, _ in self.seen}
            ),
            "ir_sources_without_sink": len(self.sources.keys() - linked),
            "ir_sources_with_only_partial_paths": len(
                (self.sources.keys() & linked) - verified
            ),
            "resolved_internal_call_sites": len(self.resolved_calls),
            "unresolved_tainted_or_ambiguous_call_sites": len(self.unknown_calls),
            "budget_events": sum(v for k, v in self.limits.items() if "budget" in k),
            "unsupported_construct_observations": sum(
                v
                for k, v in self.limits.items()
                if "unsupported" in k or "complex" in k
            ),
            "runtime_reachability": "UNKNOWN",
        }
        self.r.metadata["ir_limits"] = dict(self.limits)
        self.r.metadata["ir_boundary_sample"] = self.boundaries
        self.r.inventory["tree_cache_hits"] = self.cache.parse.cache_info().hits
        self.r.inventory["ir_cache_hits"] = self.ir.cache_info().hits
        self.ir.cache_clear()
        self.cache.parse.cache_clear()
        self.lines.cache_clear()
        self.lookup.cache_clear()
