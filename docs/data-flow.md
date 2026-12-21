# Source-to-sink analysis

Deep mode indexes Rust, Go, JS/JSX, TS/TSX and Python through platform wheels for Tree-sitter. The existing standard-mode Python AST pass remains in place. Each language adapter lowers named syntax fields to assignments, references, calls, fields, collection elements, conversions and returns. Functions are indexed by path, package and symbol. JS relative imports, simple Python imports, declared sibling Rust modules and same-package Go functions have bounded resolution.

The abstract interpreter carries a source location through assignments, parameters, returns and modeled transformations. Object properties retain separate values. Explicit Rust request builders carry destination and payload to send. Modelled Go and JS APIs distinguish request construction, payload, headers and dispatch. Collection support retains a representative contributing source. Base64 and recognized encryption operations preserve taint. Key ownership and recipient authorization require independent evidence.

| Verification | Evidence |
| --- | --- |
| STATIC_PATH_VERIFIED | Modeled static operations connect a source to a sink |
| PARTIAL_PATH | A candidate path crosses a gap such as an unknown call or dynamic dispatch |
| HEURISTIC_MATCH | A rule identifies a capability or location without a proven value chain |
| UNRESOLVED | A recognized source has no modeled sink |
 
Every step has a path, one-based line, operation and source-line SHA256. Runtime verification is outside this version. Manual annotations in the published example have their own provenance under `metadata.analyst_review`.

Limits include 256 KiB per IR source file, 100,000 indexed functions as a scheduling threshold, six cached syntax trees, 150 cached function bodies, seven call frames, 32 retained trace steps, two million expression visits, and a 75-second analysis budget. Large repositories schedule lexical candidates and two rounds of callers, with actual propagation through resolved calls only. Counted functions can terminate early at a barrier. Reported barrier counts include repeated visits; the sampled locations are not a count of distinct defects.

Coverage is incomplete for branches, pattern matching, closures, general Rust macros, trait and interface dispatch, JS callbacks and Promise chains, module re-exports, reflection, alias mutation and complex destructuring. A dynamic destination is reported as unknown. The IR cache is bounded and in-memory during one scan. Persistent incremental whole-program call graphs and compiler-grade points-to analysis are future work.

## File coverage in v0.2.11

Inventory counts accepted text plus recorded omissions. An excluded directory can represent many files. An interrupted walk can leave an unknown total. Inspect `metadata.inventory_omissions` and `inventory_gap`. The Static Rules denominator remains all accepted text files. `metadata.static_rule_files` records the disposition and reason per file. ANALYZED means the applicable YAML rules were run. Endpoint discovery and other passes have independent scopes.

`raw_coverage` equals the original percentage. `eligible` subtracts only NOT_APPLICABLE entries. `applicable_coverage` divides analyzed by eligible and stays unknown for an empty denominator. UNSUPPORTED, EXCLUDED, SKIPPED, FAILED and BUDGET_EXHAUSTED remain gaps in their respective dimensions. The raw dimension still controls completeness. Markdown and repository metadata can be outside rule scope while retaining inventory records. Swift, Objective-C, HTML, shell startup files, Dockerfiles, Go dependency inputs and recognized source templates now receive generic rules. Parser support is unchanged.

Sensitive Data Flow counts function entries visited. Check `metadata.security_resolution`, `ir_index_gaps` and `ir_entry_gaps` for barriers, unresolved calls and cuts. Observations can repeat and do not establish a total population of paths.

## v0.3.0

[IR evidence and labeled comparisons](v0.3.0/ir.md) describe cross-file wrappers, parameter binding, fields, guard handling and source recognition. Inspect `metadata.ir_source_gap_sample` with the resolution counters. A sampled barrier identifies where analysis encountered uncertainty. It does not prove that a hidden transfer exists.
