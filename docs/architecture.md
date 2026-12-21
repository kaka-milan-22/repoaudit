# Architecture

## Detection quality in deep mode

The original sensitive-data IR finishes its accounting before the web analysis starts. A separate bounded pass reuses Python ASTs and reads Go and Rust from the same snapshot. The typed request traces are stored in `flows` and linked by exact evidence sequences. The emitted legacy rules and structured observations remain distinguishable by ID. Rule-only and flow-only switches are internal controls for paired measurements. Neither is selectable by a target configuration.

After the pinned Semgrep adapter, bounded sink constraints may move a scanner observation into `capabilities`. Raw scanner results, severity, identifiers and evidence remain auditable. See [context](v0.3.1/context.md) for supported proofs. No trusted scanner policy changes during a scan.

These additive fields retain the 0.3.0 JSON schema family. Consumers may default missing `line_range` to the primary line, treat missing `evidence_class` as unknown and use `flow_indices` to dereference paths. CONFIRMED_STATIC_EVIDENCE describes a linked verified static path. SUSPICIOUS_BEHAVIOR requests context. HEURISTIC_MATCH flags a pattern. INCOMPLETE_ANALYSIS marks unresolved or partial paths. SARIF mirrors the class in result properties, includes codeFlows for linked paths and retains run properties. `checks[].outcome` remains the native execution result. `metadata.scanner_coverage` adds a separate analysis status. Never interpret unsupported, skipped, failed, timed out, partial or stale analysis as a negative finding.


The CLI orchestrates a single pinned snapshot. Acquisition resolves public GitHub refs through HTTPS, reads a size-bounded archive, or reads an isolated local Git object store. Local directories without a usable commit receive a synthetic text snapshot identifier. File names, bytes and project instructions remain data.

The YAML engine records line digests. Dependency declarations, endpoint citations and the Python AST pass share the same snapshot. Deep mode adds Tree-sitter indexing, bounded call resolution and IR interpretation. The Rule Engine re-enumerates matches before reusing a cached offset order. File, rule and scan budgets cap stored positions. Every truncated rule/file contributes to omission counters. The analyzer schedules scanners against a disposable projection with bounded concurrency, one by default. Adapter output contributes independent evidence and coverage. Package observations are grouped by manifest, package, installed version and explicit advisory aliases. Unknown severity remains visible in each observation.

Ordinary credential, network, build and process primitives are reported as capabilities. Deterministic findings are ranked for optional semantic review. Full reviews require an exact echoed primary line, eight structured observations and references into a bounded evidence packet. Claims about intent still require human judgment. A valid conflicting expected-behavior annotation requests review. The original deterministic evidence and tool results survive.

Reports include independent dimensions for acquisition, inventory, parsing, rules, flow, dependencies, semantic review, workflow analysis, release integrity and runtime execution. Read each unit and limitation. A complete workflow file count means the applicable static rules saw those files. A completed dependency adapter means it returned usable output. Neither measure estimates overall program safety.

Use `--progress` for stage updates on stderr. SIGINT requests cancellation. Scanner cleanup terminates subprocesses and removes named containers on ordinary cancellation or timeout. A host crash or SIGKILL can interrupt cleanup.

## Decision boundaries

Five renderers consume Report.assessment. The legacy status retains the old precedence: HIGH/CRITICAL, MEDIUM, coverage gaps, then no significant findings. A semantic conflict is retained as a reviewer annotation. Semantic output has no authority over either the legacy risk status or the independent risk dimensions. The independent malicious-behavior dimension excludes dependency advisories. Release verification operates on separately supplied artifacts and signed provenance. A source audit alone cannot establish artifact identity.

The bounded reverse caller index prioritizes sensitive operations, then forward interpretation validates arguments and returns. Rust concrete method bodies can resolve within a file or supported sibling module. Dynamic trait calls retain candidate locations and explicit uncertainty. General Rust module visibility, associated types, feature selection, generic dispatch, conditionals and dependency implementations remain incomplete. No runtime is involved.

## Semantic review in 0.2.5

The orchestrator supplies a commit-bound snapshot and deterministic report. Candidate admission precedes bounded Tree-sitter context retrieval. The provider adapter maps one explicit endpoint and protocol to a request, decodes native completion/refusal states, and normalizes usage. The review scheduler reserves budget per attempt, serializes the initial protocol check, then admits bounded parallel work. The citation validator retains model opinions as separate annotations. Report formats share the serialized assessment and usage fields. [Configuration and interpretation](semantic-review.md)

## Pipeline in v0.3.0

Acquisition and inventory establish one text snapshot. The Rule Engine, structural checks and Python AST construction share a file walk. The AST tracker and optional deep IR interpreter consume the resulting index. Six external adapters run when configured. Optional native CodeQL or SARIF import finishes before advisory correlation, exposure analysis, DOM evidence correlation and deduplication. The source and sink columns use one-based Unicode code points where available.

A Finding retains its primary evidence, path identity and scanner observations. CodeQL reports remain distinct when their paths differ. A DOM merge requires the same operand, source digest, rule semantics and one unambiguous operation. The maximum reported severity survives. Review admission uses the same location fingerprint as SARIF v2. A separate copy supplies optional model review and local preview. The orchestrator accepts only annotations, review accounting and semantic check results from that stage. Deterministic evidence and risk assessment stay local.

The final report normalizes coverage and attaches references into existing findings, flows and file manifests. [JSON contract and migration](v0.3.0/report.md) · [Resource limits](v0.3.0/rules.md) · [Projection receipts](v0.3.0/projection.md)
