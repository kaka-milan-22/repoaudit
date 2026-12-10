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
