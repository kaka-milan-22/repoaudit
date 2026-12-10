# v0.2.0 release readiness

**READY_FOR_RELEASE for the documented static CLI**, subject to green native CI on the exact publication commit. The earlier beta recommendation is superseded by the [final security gate](final-security-audit.md). The static audit runs independently, and the optional semantic annotations are experimental human-review material. They have no authority over risk ratings. An independent human source-security review of RepoAudit is still pending. This hardening pass introduced no known unresolved critical self-security finding. The available tests and self-review do not establish the absence of such findings.

## Same-commit comparison

All three reports concern feigeCode/navop at b8b0c3e3614da0b5e18b6deefea678602cb1794b. The original two reports remain in docs/examples and docs/v0.2. This directory contains separate reproducible static findings and the actual paid-review annotations.

| Measure | Initial | Second | Third |
| --- | --- | --- | --- |
| Legacy status | REVIEW_REQUIRED | HIGH_RISK | HIGH_RISK |
| External adapters completed | 0 | 6 | 6 |
| Parsed files | Rust unsupported | 2,342 / 2,352 | 2,342 / 2,352 |
| Indexed functions visited as entry bodies | Rust unsupported | 1,703 / 41,146 | 1,763 / 41,146 |
| Initial clues | 121 | 120 unresolved sinks, one local process | Same 121 revalidated by line digest |
| Verified static paths including analysts | 0 | 1 | 1 |
| Partial / heuristic / unresolved flow records | First-generation schema | 2 / 120 / 39 | 2 / 120 / 39 |
| Dependency records | No adapter available | 148 | 209 observations grouped into 148 |
| LLM | Disabled | Disabled | Three selected source paths reviewed |

The four static decisions are NO_CONFIRMED_BEHAVIOR, CRITICAL, UNVERIFIED and PARTIAL. The recommendation is ISOLATED_EVALUATION_ONLY. Critical is the maximum official vulnerability severity. All 148 advisory records matched a locked version; 18 were direct, 35 had both direct and transitive edges and 95 were transitive. All 148 retain unknown vulnerable-function reachability and production inclusion. Cargo edges are relative to local lockfile packages. The vulnerable symbol, build flags and deployed platform were not established.

The engine observed 70 IR source positions, 17 sink sites and 1,560 resolved internal call sites; 473 tainted or ambiguous call sites remained unresolved. Entry counts measure scheduling. The third scan yielded zero new verified source-to-sink paths. The previous verified token-to-log path and partial refresh-token-to-injected-HTTP path were retained after checking all supporting source lines. Concrete runtime transport remains unresolved. The other reviewed boundaries (vault, database passwords, SSH key use, LLM client, plugin runtime, public MCP and updater) retain the evidence and limits in [the second review](../v0.2/navop-review.md). No target code ran. Navop release signer, provenance and source equivalence remain unverified.

## Independent quality results

Development static corpus: 75 labeled cases, 30 TP and 45 TN. The independent static corpus has 12 cases: six TP, four TN, zero FP, one FN (conditional Python logging of a token prefix) and one ambiguous dispatch without known ground truth. Precision 100%, recall 85.71%, F1 92.31% over known ground truth. The unresolved fixture is retained. Detailed timing, memory and class breakdowns are in [the static holdout](independent.json).

All seven frozen, independently scored semantic cases passed citation checks. Four matched the human semantic class; three had valid citations and wrong classes. The model answered insufficient evidence three times, correctly once. It missed the suspicious concealed-dispatch case, abstained on a benign configured plugin, and overstated the intent of an insecure updater. There were no explicit model refusals. Static rules alone emitted zero security alerts for these seven snippets. With manually supplied candidate locations, the model flagged two of three risk cases and no benign cases; one unknown-truth case is retained outside binary scoring. This measures reviewer triage conditional on candidate selection. Autonomous finding generation gained zero confirmed findings on Navop. Its token logging annotation recognized the risk but missed that the full short token reaches the logger. The other two annotations remained inconclusive. Repository-wide FP and FN cannot be estimated from this audit.

The first two semantic snippets were calibration only. All attempted requests, including unsuccessful protocol calibration, are accounted for. The remaining seven cases were frozen before execution. See [per-case decisions, model ID, recorded provider token usage, time and USD accounting](semantic-results.json). Costs are calculated at published API rates, without invoice reconciliation. No tools or executable actions were exposed to the model. Prompt and schema were frozen for the holdout and Navop runs. AI is experimental and disabled by default.

## Verification

The ten offline attestation scenarios used an independently signed public GitHub CLI demo artifact. They exercised valid policy, wrong digest, signer, issuer, repository, commit and workflow, tampered provenance, missing attestation and unavailable verifier. No artifact was executed. Build provenance verification does not prove source-to-binary equivalence. Standalone Cosign remains without an independent positive test on this host.

Self-review covered the new parser and correlation paths, same-commit evidence binding, annotation isolation, model endpoint selection, no-tools API use and pre-reserved spend. Scanner execution retains pinned images, offline networks, read-only mounts and non-root resource limits. Model citation checks cannot validate the meaning of an arbitrary sentence. The release still has limited polymorphic dispatch, build-profile analysis and real-world false-negative coverage. Next gate: independent source review and real-user feedback.

The complete macOS arm64 regression run passed 152 tests with the six real scanners and all ten attestation scenarios enabled. Locked sync, Ruff, formatting, mypy, package build, dependency audit, doctor, both CLI fixture scans and a clean Python 3.13 wheel installation succeeded. The offline wheel-install attempt without a prepopulated dependency cache failed resolution; offline source scanning works after installation. Native Linux amd64 validation is a push-triggered CI job with offline scanner integration following separate preparation. The commit-linked CI run is the authoritative result for that platform.
