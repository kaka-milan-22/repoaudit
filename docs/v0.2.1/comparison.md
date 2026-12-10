# v0.2.1 advisory accuracy regression

Both comparisons used the same digest-pinned scanner catalog, the prepared offline databases and deep static analysis with AI disabled. The targets were never built or run. A public GitHub API rate limit during the final run was handled by verifying the supplied SHA through the GitHub CLI and acquiring its immutable codeload archive with RepoAudit's normal size, path and file restrictions. Optional hosted repository metadata was not refreshed. Source evidence and scanner counts are comparable.

## AnB · ec5c1c5864ae5f8220753824e782d3807925faf4

| Measure | v0.2.0 baseline | v0.2.1 |
| --- | --- | --- |
| Advisory observations / identities reported | 8 / 8 | 8 / 4 |
| Official severity ceiling | HIGH | HIGH |
| Effective application exposure | Unknown reachability | UNDETERMINED on all four |
| Gitleaks test signals | 2 MEDIUM | 2 INFO, SYNTHETIC_TEST_SECRET |
| Scorecard Pinned-Dependencies | FAILED | Execution COMPLETED, exit 0, individual check NOT_APPLICABLE, score −1, reason “no dependencies found” |
| Parser / function entry bodies | 68/68 · 572/572 | 68/68 · 572/572 |
| Malicious behavior / completeness | INSUFFICIENT_COVERAGE / INCOMPLETE | NO_CONFIRMED_BEHAVIOR / PARTIAL |
| Recommendation | ISOLATED_EVALUATION_ONLY | ISOLATED_EVALUATION_ONLY |

The two scanners reported golang.org/x/crypto at v0.52.0 and 0.52.0. Observed production-source imports were argon2 and sha3. Neither is among the packages listed in these four advisories. The scanner records were separately checked against the official aliases and affected import paths. No vulnerable-symbol call was established. Transitive source, generated files, build selection and production artifacts were not verified. The NOT_APPLICABLE result belongs to the Scorecard check only.

| Go advisory | Explicit alias | Listed packages | Highest reported severity |
| --- | --- | --- | --- |
| [GO-2026-5932](https://vuln.go.dev/ID/GO-2026-5932.json) | Same Go ID in both scanners | openpgp and six subpackages | UNKNOWN |
| [GO-2026-6303](https://vuln.go.dev/ID/GO-2026-6303.json) | CVE-2026-56854 | ssh | HIGH |
| [GO-2026-6354](https://vuln.go.dev/ID/GO-2026-6354.json) | CVE-2026-78662 | ssh | MEDIUM |
| [GO-2026-6355](https://vuln.go.dev/ID/GO-2026-6355.json) | CVE-2026-56855 | ssh | MEDIUM |

Both retained Gitleaks signals have test assertions and patterned test bytes (one base64-encoded). Reported locations are e2e/full_test.go:95 and internal/strength/strength_test.go:31. The report stores line hashes and redacted scanner-location evidence. The IR observed 391 resolved internal call sites, 11 unresolved security-relevant sites, 2,039 unsupported construct observations, zero budget events and zero IR source/sink pairs. These counters have no whole-program denominator.

[Baseline JSON](anb-baseline.json) · [Patch JSON](anb.json) · [HTML](anb.html)

## Navop · b8b0c3e3614da0b5e18b6deefea678602cb1794b

The previous and current reports each contain 209 advisory observations in 148 dependency findings, with a CRITICAL maximum and undetermined production exploitability. Both have 193 findings including the manually confirmed token logging finding. The prior two analyst flows were retained after rechecking every supporting line digest. Flow counts remain one static verified, two partial, 120 heuristic and 39 unresolved. Fourteen Gitleaks signals retain MEDIUM/POTENTIAL_SECRET for review; lack of fixture provenance does not establish a real credential. Scorecard Pinned-Dependencies scored 0 and returned FINDINGS. That zero is a measurable policy finding and differs from an unscored −1.

Parser coverage is 2,342/2,352 files and entry coverage 1,763/41,146 functions. There were 473 unresolved security-relevant calls, 10,014 unsupported construct observations and nine budget events. Assessment remains NO_CONFIRMED_BEHAVIOR / CRITICAL / UNVERIFIED / PARTIAL with ISOLATED_EVALUATION_ONLY.

[Previous report](../hardening/navop.json) · [Patch JSON](navop.json) · [HTML](navop.html)
