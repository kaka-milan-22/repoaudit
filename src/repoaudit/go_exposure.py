"""Inspect Go source and manifests as data. Never load or build a Go project."""

import re
from collections import defaultdict
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath
from typing import Any

from tree_sitter import Node

from .language_ir import child, parser, txt
from .models import Finding

PLATFORM = re.compile(
    r"_(?:linux|windows|darwin|freebsd|netbsd|openbsd|aix|android|ios|dragonfly|illumos|plan9|solaris|wasip1|js|amd64|arm64|386|arm|riscv64|ppc64le?|mips\w*|s390x|loong64|wasm)(?:_test)?\.go$"
)


def nodes(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


def mod_info(source: str) -> tuple[str, dict[str, tuple[str, str]], bool]:
    module = ""
    required = {}
    block = ""
    replacement = False
    for line in source.splitlines():
        body, _, comment = line.partition("//")
        fields = body.strip().split()
        if not fields:
            continue
        if fields == [")"]:
            block = ""
            continue
        directive = block or fields[0]
        args = fields if block else fields[1:]
        if directive in {"replace", "exclude"}:
            replacement = True
        if args == ["("]:
            block = directive
            continue
        if directive == "module" and args:
            module = args[0].strip('"')
        if directive == "require" and len(args) == 2:
            required[args[0]] = (
                args[1],
                "TRANSITIVE" if comment.strip() == "indirect" else "DIRECT",
            )
    return module, required, replacement


def analyze_go(files: Mapping[str, str], findings: list[Finding]) -> None:
    from .advisories import identity

    targets = [
        f for f in findings if f.advisories and identity(f.advisories[0])[0] == "go"
    ]
    if not targets:
        return
    mods = {
        str(PurePosixPath(n).parent): mod_info(files[n])
        for n in files
        if PurePosixPath(n).name == "go.mod"
    }
    # Collect only imports of advisory-relevant modules and local module edges.
    wanted = {f.advisories[0].package for f in targets}
    imports: dict[str, list[dict[str, Any]]] = defaultdict(list)
    edges: dict[str, set[str]] = defaultdict(set)
    entries: set[str] = set()
    for name in files:
        if not name.endswith(".go"):
            continue
        source = files[name]
        if len(source) > 256 << 10:
            continue
        path = PurePosixPath(name)
        owner = next((str(p) for p in path.parents if str(p) in mods), None)
        if owner is None:
            continue
        module = mods[owner][0]
        rel = path.parent.relative_to(owner).as_posix()
        localpkg = module + ("/" + rel if rel != "." else "")
        root = parser(".go").parse(source.encode()).root_node
        if root.has_error:
            continue
        test = name.endswith("_test.go")
        conditional = bool(
            PLATFORM.search(name)
            or re.search(r"(?m)^//(?:go:build|\s*\+build)\s", source)
        )
        if (
            not test
            and not conditional
            and any(
                n.type == "package_clause" and txt(n).split()[-1] == "main"
                for n in root.named_children
            )
        ):
            entries.add(localpkg)
        bindings: dict[str, dict[str, Any]] = {}
        for decl in root.named_children:
            if decl.type != "import_declaration":
                continue
            for spec in nodes(decl):
                if spec.type != "import_spec":
                    continue
                target = txt(child(spec, "path")).strip('"`')
                if not test and not conditional:
                    edges[localpkg].add(target)
                if not any(target == m or target.startswith(m + "/") for m in wanted):
                    continue
                alias = txt(child(spec, "name")) or target.rsplit("/", 1)[-1]
                item = {
                    "file": name,
                    "line": spec.start_point.row + 1,
                    "package": target,
                    "source_package": localpkg,
                    "scope": "TEST" if test else "PRODUCTION",
                    "conditional": conditional,
                    "calls": [],
                }
                imports[owner].append(item)
                bindings[alias] = item
        if not bindings:
            continue
        for fn in root.named_children:
            if fn.type not in {"method_declaration", "function_declaration"}:
                continue
            # Any possible shadow in this function prevents a confirmed package binding.
            shadow: set[str] = set()
            calls = []
            for n in nodes(fn):
                if n.type in {
                    "parameter_declaration",
                    "variadic_parameter_declaration",
                    "short_var_declaration",
                    "var_spec",
                    "const_spec",
                    "range_clause",
                }:
                    lhs = child(n, "left")
                    ids = list(nodes(lhs)) if lhs else n.children_by_field_name("name")
                    shadow.update(txt(v) for v in ids if v.type == "identifier")
                if n.type == "call_expression":
                    calls.append(n)
            for call in calls:
                func = child(call, "function")
                if func is None or func.type != "selector_expression":
                    continue
                recv = txt(child(func, "operand"))
                if recv not in bindings or recv in shadow:
                    continue
                bindings[recv]["calls"].append(
                    {
                        "symbol": txt(child(func, "field")),
                        "line": call.start_point.row + 1,
                        "function": txt(child(fn, "name")),
                        "entry": txt(child(fn, "name")) in {"main", "init"}
                        and fn.type == "function_declaration"
                        and localpkg in entries
                        and call.parent is not None
                        and call.parent.type == "expression_statement"
                        and call.parent.parent is not None
                        and call.parent.parent.parent == child(fn, "body"),
                    }
                )
    reachable = set(entries)
    todo = list(entries)
    while todo:
        for target in edges[todo.pop()] - reachable:
            reachable.add(target)
            todo.append(target)
    for f in targets:
        a = f.advisories[0]
        manifests = {
            str(PurePosixPath(x.evidence.file).parent)
            for x in f.advisories
            if x.evidence
        } or {str(PurePosixPath(f.evidence.file).parent)}
        specs = [s for x in f.advisories for s in x.affected_imports]
        affected = {str(s["path"]) for s in specs if s.get("path")}
        records = [
            r
            for m in manifests
            for r in imports[m]
            if r["package"] == a.package or r["package"].startswith(a.package + "/")
        ]
        matches = [r for r in records if r["package"] in affected]
        matched_calls = [
            dict(file=r["file"], scope=r["scope"], conditional=r["conditional"], **c)
            for r in matches
            for c in r["calls"]
            if any(
                s.get("path") == r["package"]
                and isinstance((symbols := s.get("symbols")), list)
                and c["symbol"] in symbols
                for s in specs
            )
        ]
        requirements = [
            mods[m][1][a.package]
            for m in manifests
            if m in mods and a.package in mods[m][1]
        ]
        version_match = any(
            identity(a.model_copy(update={"version": v}))[2] == identity(a)[2]
            for v, _ in requirements
        )
        restricted = (
            len(manifests) != 1
            or any(m not in mods or mods[m][2] for m in manifests)
            or any(PurePosixPath(n).name == "go.work" for n in files)
            or any(s.get("goos") or s.get("goarch") for s in specs)
        )
        proved = (
            version_match
            and not restricted
            and any(
                c["entry"] and not c["conditional"] and c["scope"] == "PRODUCTION"
                for c in matched_calls
            )
        )
        state = (
            "AFFECTED_SYMBOL_REACHABLE"
            if proved
            else "POTENTIALLY_REACHABLE"
            if matches and version_match and not restricted
            else "REACHABILITY_UNKNOWN"
        )
        f.effective_exposure.update(
            version_match=version_match,
            version_status="MODULE_VERSION_MATCH"
            if version_match
            else "REACHABILITY_UNKNOWN",
            dependency_relationship=", ".join(
                sorted({kind for _, kind in requirements})
            )
            or "UNKNOWN",
            relationship_scope="go.mod requirements; replacement, build selection and runtime use may differ",
            affected_packages=sorted(affected),
            package_reachability="AFFECTED_PACKAGE_PRESENT"
            if matches
            else "REACHABILITY_UNKNOWN",
            symbol_reachability="AFFECTED_SYMBOL_REACHABLE"
            if proved
            else "REACHABILITY_UNKNOWN",
            reachability=state,
            effective_exposure=state
            if state != "REACHABILITY_UNKNOWN"
            else "UNDETERMINED",
            production_import_evidence=sum(r["scope"] == "PRODUCTION" for r in matches),
            test_import_evidence=sum(r["scope"] == "TEST" for r in matches),
            module_import_evidence=[
                {k: v for k, v in r.items() if k != "calls"} for r in records
            ][:100],
            observed_module_imports=sorted({r["package"] for r in records}),
            import_evidence=[
                {k: v for k, v in r.items() if k != "calls"}
                | {"on_main_import_graph": r["source_package"] in reachable}
                for r in matches
            ][:100],
            symbol_evidence=matched_calls[:100],
            build_selection_uncertain=restricted
            or any(r["conditional"] for r in matches),
            limitation="Source-level imports and calls only; vendoring, generated code, transitive packages, build selection and runtime reachability are not fully resolved.",
        )
