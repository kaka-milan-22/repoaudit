# Release notes

## v0.2.1

Normalize Go module versions before correlating explicit advisory aliases. Preserve each scanner observation, original version, severity, affected import/symbol metadata, fixed versions and source provenance. Report module matches separately from source-observed imports, call-site evidence and effective application exposure. Add conservative fixture-secret classification, sanitized scanner diagnostics and independent Scorecard execution/check statuses. Display function-entry counts separately from call/flow resolution. AI remains experimental, disabled by default and advisory only. [Pinned AnB and Navop results](docs/v0.2.1/comparison.md).

The pinned AnB audit retained all eight original scanner observations and grouped them into four advisory identities. The highest official severity is HIGH; effective application exposure is UNDETERMINED. Source imports of argon2 and sha3 differ from the affected ssh and openpgp packages. Transitive reachability remains unknown. Both synthetic test signals remain visible. Scorecard completed successfully; its unscored Pinned-Dependencies check is recorded as NOT_APPLICABLE. The Navop regression retained all 209 advisory observations across 148 findings and the previously verified sensitive logging finding.

The complete local suite passed 173 tests, including six real scanner integrations and ten attestation scenarios. Source-only analysis cannot establish runtime exploitability or prove arbitrary software safe. AI Review is experimental, disabled by default, and has no authority over risk ratings.

## v0.2.0

RepoAudit now presents separate decisions for malicious behavior, vulnerability severity, supply chain integrity and audit completeness. All formats retain the legacy overall status. The static audit works with AI disabled.

Rust analysis indexes selected concrete and trait methods, records possible dispatch targets, propagates arguments and return values across supported wrappers, and recognizes structured logging macros. Direct Python imports no longer downgrade a resolved return solely because it crossed files. The independent static holdout detected six of seven labeled positive paths and produced no false positives in four labeled negative cases; another case has unknown ground truth.

Dependency reporting correlates aliases across scanners, preserves native severities and distinguishes locked-version evidence from release and function reachability. Attestation testing covers independent positive evidence plus altered artifact policy and missing verifiers. Source-to-binary equivalence remains unverified.

See [validation and readiness](docs/hardening/readiness.md), [third source audit](docs/hardening/navop.html), [source audit with AI annotations](docs/hardening/navop-with-ai.html), and [independent metrics](docs/hardening/independent.json).

The frozen real-model holdout achieved 7/7 citation validation and 4/7 semantic accuracy. Experimental AI review remains off by default and advisory only. Seventeen OpenAI requests including calibration and Navop consumed 16,207 tokens, USD 0.011578 at published rates.

Release gating includes a read-only self audit, full-history Gitleaks, sensitive-data checks on reports/cache/logs, isolated wheel installation and removal, and native Linux scanner protocols. [Final security audit](docs/hardening/final-security-audit.md).
