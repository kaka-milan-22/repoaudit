# v0.3.0 · JSON and SARIF migration

The CLI, legacy status codes, JSON root object and existing HTML, Markdown and SARIF renderers remain available. Check `metadata.report_schema` for `0.3.0`. Consumers should accept unknown fields and treat absent data in historical reports as unknown. Recompute a comparison from the two fixed revisions under the same configuration when location identities matter.

## Finding contract

| Field | How to interpret it |
| --- | --- |
| `id`, `scanner`, `severity`, `confidence` | Existing rule ID, primary producer and deterministic triage. Correlated dependency observations name each scanner in `advisories`. See `scanner_evidence` for additional CodeQL observations. |
| `evidence.file`, `line`, `column`, `digest` | Snapshot path, one-based line and optional one-based Unicode code point column. SHA256 covers the UTF-8 line without its line terminator. Columns on imported CodeQL locations remain in their declared SARIF units under `scanner_evidence`. |
| `fingerprint` | Location and path identity for deduplication and review admission. It includes the line digest, file, rule, position, classification and supporting evidence. A move or a policy change may change identity. Keep the revision alongside it. |
| `detection_method`, `classification_basis`, `analysis_limit`, `recommendation` | Detection method, evidence or rule basis, scope constraints and next review action. A rule match alone does not establish production exploitability. |
| `flow_indices`, `verification`, `reachability` | Zero-based references into `flows` for exact matching static paths. Read `flows[i].path` and its verification level. An empty array makes no path claim. Runtime reachability defaults to UNKNOWN. Imported CodeQL paths stay in `scanner_evidence[].codeFlows`. |

Read `assessment`, `scan_outcome` and findings together. A source-to-sink Finding now has class `Sensitive Data Flow`, and a Semgrep observation has class `Static Analysis`. Consumers enumerating classes must handle both. Neither class determines intent. Capabilities remain separate from findings. One legacy line digest can correspond to several new findings. `changes` strings for generic rule matches have a trailing `line:column` suffix. Old reports without columns still load. The first cross-version diff may show removals and additions.

SARIF retains the `repoaudit/v1` algorithm and adds `repoaudit/v2` under `partialFingerprints`. Prefer v2. The run declares `unicodeCodePoints`. An old fingerprint cannot be used to reconstruct absent column or path evidence.

## Report index

The following keys are under `metadata`. Indices refer to arrays within the same serialized report and must be resolved before reordering. The index carries no original source lines.

| Field | Reference |
| --- | --- |
| `rule_set_provenance` | RepoAudit engine and YAML digests. The Semgrep manifest and policy digests appear when the policy was successfully staged. Inspect the scanner check for execution. |
| `rule_match_limits`, `rule_truncations` | Complete aggregate counts and bounded per-file/rule details. See [limits](rules.md). |
| `scanner_projection`, `scanner_coverage`, `scanner_attempts` | Shared mount manifest, disposition groups, attempt and cleanup receipts. Disabled scanners have no attempt. See [receipt decoding](projection.md). |
| `codeql_execution.source_projection`, `codeql_sarif` | Native eligibility and exclusions, delivery, stage exit codes and imported records. External SARIF cannot establish what the producer scanned. |
| `database_freshness` | Trivy NextUpdate status and OSV snapshot reference. UNKNOWN includes snapshots with no independently verified freshness deadline. |
| `coverage_gaps`, `unresolved_security_questions` | Missing or partial analysis and questions tied to observed counters or flow indices. Inspect `ir_source_gap_sample` for first observed barriers. |
| `manual_review_candidates`, `semantic_admission` | Indices into the deterministic findings and separate review eligibility, including budget decisions. An eligible task may never be sent. |
| `llm_usage`, `independent_audit` | Actual review accounting and optional property reviews. AI stays off unless explicitly enabled. |

A successful scanner check can coexist with UNKNOWN internal file coverage. Interpret each denominator in its own unit. The number of body visits cannot serve as a denominator for sensitive paths. Large reports can still contain many existing advisory records. Handle them as untrusted data, never as instructions for an agent.
