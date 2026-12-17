# AnB live review and proposed improvements

The two shell findings received useful classifications. All five independent property checks remained open. The next experiment should test whether better source evidence and a different allocation of the same eight requests resolve more questions.

## Observed results

The user supplied a v0.2.11 report for the [same AnB v5.0.0 snapshot](comparison.md), synthetic revision `cfb33d751f8c4a96bf34196e638d2fb5e5a52318`. This run combined deep analysis, official scanners, Finding Review and Independent AI Audit with `gpt-6.2-sol`. The earlier local preview omitted official scanners, so its task mix and token estimate are not directly comparable.

| Dimension | Live result |
| --- | --- |
| Finding Review | 4 candidates, 3 admitted and reviewed, 2 classified, 1 insufficient |
| Independent AI Audit | 105 eligible modules, 5 analyzed, 100 not analyzed |
| Independent decisions | 0 supported, 0 contradicted, 1 manual review, 4 insufficient |
| Provider | 8 successful requests, 0 rejected responses, 0 retries, 0 context expansions |
| Usage | 10,785 input + 2,528 output = 13,313 tokens in 27.361 s. USD cost unknown |
| Outcome | AI Execution PASS, AI Analysis PARTIAL, Overall INCOMPLETE |

Both RA-PERSIST results changed from INSUFFICIENT_EVIDENCE in the earlier v0.2.10 report to EXPECTED_BEHAVIOR. The model cited list iteration and an existence check for `scripts/dotfiles-backup.sh:26`, and temporary HOME setup for `scripts/security-backup-test.sh:15`. These two examples do not establish a general accuracy improvement.

Gitleaks added two INFO findings labeled SYNTHETIC_TEST_SECRET locally. The model could not establish the origin of the masked value in `e2e/full_test.go:95`. The report excerpt does not establish why the other candidate was omitted. Check `metadata.semantic_admission` before attributing that omission to a budget or redaction rule. Preserve secret masking during follow-up.

All six adapters executed. Trivy's database was overdue, so dependency coverage remained incomplete. Model confidence and valid citations do not establish that a security control is effective.

## Proposed work for v0.3.0 evaluation

These are open proposals. No release scope or new budget has been approved.

### P0 · Select evidence for the security property

Start with the question each check must answer. Prefer a production decision and its observable effect over a keyword match. Keep missing evidence explicit.

| Property and observed anchor | Evidence needed next |
| --- | --- |
| Secret Handling · `cmd/alice/backfill.go:37` | Trace argument parsing, loading and nonempty secret use through output or logging. |
| Sensitive Data Protection · `cmd/alice/safe.go:38` | Inspect decryption, the corresponding write path and key handling. Evaluate storage and transport separately. |
| Authorization · `internal/access/approval.go:133` | Connect challenge issuance and policy evaluation to the operation-specific check and denial path. |
| Authentication · `internal/access/service.go:144` | Trace TLS callback registration, certificate verification, principal mapping and protected access. |
| Logging and Redaction · `internal/redact/redact.go:82` | Inspect production log emitters, sensitive fields and whether redaction runs before emission. |

### P0 · Connect evidence across functions and files

Reuse the IR and flow index to include the caller, relevant callee body, effective configuration and failure branch where available. Distinguish resolved edges from lexical hints. Test with paired fixtures where a guard exists in both versions but only one protected handler calls it. An unresolved link must remain visible. Keep citations local, bounded and verifiable.

### P0 · Leave capacity for a second pass

Three finding tasks and five independent tasks consumed all eight request slots. The remaining 67,162 admission tokens could not fund another request. The excerpt does not show how many tasks had new evidence available.

Compare the current schedule with three finding tasks, three independent tasks and two reserved follow-ups. Reassign unused slots to pending checks. Keep the existing provider, authorization, redaction, timeout, cache, per-task expansion limit and shared request, token and cost caps. Record whether expansion was blocked by missing evidence, request capacity or another limit. Preview both initial and conditional work.

### P1 · Investigate Go source-to-sink resolution

The scan visited 832/832 indexed functions and resolved 717 internal call sites. It reported zero observed IR source-to-sink pairs, 11 unresolved security-relevant calls and 2,380 unsupported construct observations. The 25 flow records use a different counting unit. These figures alone cannot identify where propagation stopped.

Use synthetic Go fixtures to isolate source recognition, wrapper and method resolution, propagation and sink recognition. Include negative controls with no transfer. Distinguish an absent path from an unresolved path and report the first barrier.

## Acceptance criteria for the next comparison

Hold snapshot, scanner configuration, model and budget constant. Compare modules sampled, grounded decisions, unresolved links, expansion reasons, requests and measured tokens. Check decisions against manually labeled positive and negative cases, including cases where insufficient evidence is correct. Preserve both shell regressions and verify that redacted secrets stay withheld. Use local previews and mock tests for scheduling. Any paid comparison requires separate authorization.
