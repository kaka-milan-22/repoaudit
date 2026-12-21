# Detection quality evaluation plan

Frozen before fixture retrieval. This is a defensive static review of labeled test data. Do not execute, build or install fixtures, trust target rules or modify any truth labels.

## Development

Keep all 3,830 single-file cases, CWE, operation lines, bytes and labels from the December 21 archive. The complete historical input manifest SHA256 is `18b8099ddb6ca469a55ed8c18cf57f60921e22b942f753c8482581e11276ead4`. OWASP BenchmarkPython f1291485808b66e20ddb6b01b10dc71b3df8c8ba and 0llino/sast-benchmark 0f12ec7dff4254a8c098a3acb9af737a0aeb1c00 are development data. A detection requires the exact CWE, file, primary line within the frozen anchors and matching line digest. The original protocol maps RA-TLS to CWE-295. No aliases, additional anchors or inferred CWE mappings. Count each case once. Track never-scored alerts and all missing coverage separately. Keep all 1,235 positive cases with no eligible anchor in the denominator.

[Attribution](root-summary.json) assigns one most plausible cause per baseline error based on the archived rule inventory and observed source structures. An absent mapping or operation-specific rule takes priority over a speculative internal error. Location availability is a separate flag. Assignment, wrapper and guard attributions describe hypotheses from static evidence. Counts do not establish scanner internals. In particular, 600 Rust positives lack a corresponding detector and all 25 TLS positives lack a matching line. Target at least 20 strict Rust TP and at most 2% FPR while excluding stubs and weak evidence.

## Regression

Retain previous internal suites, historical development variants, released Semgrep pack, and integration fixtures. Track lost TP by ID across versions. Do not count regression tests in either third-party score.

## Holdout

After the code freeze, acquire only static test fixtures and companion label metadata at [semgrep/semgrep-rules bcee624](https://github.com/semgrep/semgrep-rules/tree/bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3). Take Python, Go and Rust security test families under language roots. Exclude correctness, prior tempfile and all JS/TS families, project secret paths and any fixture with exact or near-template overlap to development or local regression inputs. Reject normalized duplicates and token 5-gram Jaccard similarity ≥0.80 across sets. Group by upstream test file. Do not load upstream rules into any scanner. Pin every file and annotated case before scanning. Use only direct ruleid / ok annotations with an unambiguous matching companion rule and single explicit CWE. Use the next operation line exactly as annotated. Track ambiguous, skipped, unsupported and failed cases. An upstream rule test measures agreement on that behavior, not vulnerability prevalence. A different subtree of a previously used upstream does not guarantee project-level independence.

Compare the frozen v0.3.0 and candidate to standalone Semgrep with the same local pack. Include all jointly analyzable cases, report coverage and unmatched alerts separately and disclose differences. Do not adjust code after seeing this cohort. A subsequent change requires retirement of this cohort and a new holdout.

## Controls

Offline deep profile, disabled AI and CodeQL, digest-pinned catalog, fixed databases. Measure the native deterministic product, product without first-party flow analysis, first-party rules alone, flow alone and standalone Semgrep. Keep embedded Semgrep behavior in the no-flow arm. Report paired unique and overlapping decisions, deltas, per-batch wall time and host process peak RSS separately from scanner container limits.
