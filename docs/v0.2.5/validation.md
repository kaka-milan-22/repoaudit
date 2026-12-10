# v0.2.5 validation

## kind-reminder

Both deep audits acquired commit `cdd9f7deae18c79b7161b1fc0feb70ac9c16abbd` and ran all six official scanners with the same image digests and offline database snapshots. The static baseline used the released v0.2.4 code. Machine-readable extracts include each finding, scanner version, coverage, database identifiers and SHA256 of the complete original report. [Before](kind-before.json) · [After](kind-after.json)

| Measured quantity | v0.2.4 | v0.2.5 |
| --- | ---: | ---: |
| MEDIUM / INFO findings | 2 / 34 | 2 / 6 |
| RA-PERSIST findings | 31 | 3 |
| Dependency advisory identities / scanner observations | 5 / 9 | 5 / 9 |
| Parsed source files / indexed functions visited | 48 / 221 | 48 / 221 |
| Resolved internal call sites | 62 | 69 |
| Unsupported observations | 564 | 338 |
| Verified source-to-sink pairs | 0 | 0 |

Go import and project-name matches accounted for the discarded persistence noise. The remaining shell indicators still require context. The old unsupported counter included 210 integer literals, 17 nil literals, 20 Boolean literals and 221 encounters with complex control flow. The new counter includes 234 complex control-flow observations. Encounter counts can rise as additional calls resolve. Runtime reachability is unknown. The final assessment reports NO_CONFIRMED_BEHAVIOR, MEDIUM vulnerability risk, UNVERIFIED supply chain integrity and PARTIAL audit completeness.

## Real provider evidence

Two one-request controls reproduced HTTP 400 with unsupported_parameter for max_tokens on gpt-6.2-sol and gpt-5.6. This establishes one concrete cause of the legacy failures. It does not recover the raw errors of all 32 historical requests. [Sanitized control results](baseline-api.json)

| Workload | Requests | Citations validated | Non-insufficient classifications | Provider-reported tokens |
| --- | ---: | ---: | ---: | ---: |
| kind-reminder, historical 4.1-mini baseline supplied by the reporter | 16 | 16 | 0 | 18,683 |
| kind-reminder, 4.1-mini Chat Completions | 7 | 7 | 0 | 9,623 |
| kind-reminder, 6.2-sol Responses, top two candidates | 2 | 2 | 2 | 3,648 |
| Independent labeled snippets, 6.2-sol Chat Completions | 7 | 7 | 4 | 9,440 |
| Synthetic compatibility probe, 4.1-mini Chat Completions | 1 | 1 | 0 | 1,053 |
| Synthetic compatibility probe, 6.2-sol Responses | 1 | 1 | 1 | 1,340 |

The new 4.1-mini repository run spent 9,060 fewer tokens reviewing fewer candidates. Classification yield remained zero. The two Responses annotations explained existing chi module advisories and explicitly left vulnerable-symbol reachability open. Neither added a confirmed vulnerability. Per-candidate comparisons across models use different samples. [Repository Chat annotations](kind-semantic.json) · [Repository Responses annotations](kind-responses.json) · [Chat probe](chat-mini.json) · [Responses probe](responses.json)

The seven previously labeled independent snippets include four exact semantic matches. Two expected behaviors received INSUFFICIENT_EVIDENCE. One PRIVACY_RISK received SECURITY_WEAKNESS. One of the correct labels was itself INSUFFICIENT_EVIDENCE. The benchmark retained all seven results and the per-class FP and FN counts. The exercise validates neither general malware detection accuracy nor an improvement in the final static risk rating. [Held-out results](heldout.json)

Each live review used the official endpoint, no retries, a cap of 1,700 output tokens and a maximum of 14,000 reserved tokens per allowed request. The repository comparison allowed at most eight Chat requests and two Responses requests. Each benchmark case allowed one request. API costs are unmeasured because no verified model pricing was configured. These were opt-in manual tests; the regression suite uses MockTransport.

## Self audit and gates

The offline deep self audit covered implementation commit `70dd4c0b46c6d9cd663214a69d2fd137f4796aeb`. All six scanners ran. Both HIGH flow findings point to intentionally suspicious inert fixtures. Gitleaks reported the pre-existing synthetic classification fixture. The self report retains HIGH_RISK and PARTIAL completeness. OSV and Trivy findings are included in its observation list. [Self audit](self-audit.json)

macOS arm64 completed 260 tests, including the prepared real scanner and attestation fixtures. Locked sync, Ruff lint and format checks, strict mypy, package build and uv audit passed. The locked Python environment contained 37 audited packages. Wheel and sdist were built locally.

## Remaining boundaries

Concrete Go receiver types, simple field values and selected net/http and os/exec calls have static models. Unknown interface targets, closures, aliases and complex control flow can hide paths. Configuration defaults and user consent remain unknown without evidence. The gate and conservative redaction can remove useful context. Citations verify locations and quoted evidence; they cannot establish a semantic conclusion. The real trials used only the two OpenAI models named above. Other adapters were regression-tested locally.
