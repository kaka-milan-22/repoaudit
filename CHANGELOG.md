# Release notes

## v0.3.1 candidate · unreleased

Deep mode adds bounded Python, Go and Rust request tracing, structural checks for selected transport settings and an evidence-preserving context pass for four Semgrep rules. The scanner pack and image catalog are unchanged. JSON and SARIF add evidence strength, paths and scanner analysis status. Markdown surfaces the same source references. Parser recovery, unknown coverage and stale offline data remain visible. See [evaluation protocol](docs/v0.3.1/protocol.md) and [release readiness](docs/v0.3.1/readiness.md).


## v0.3.0

RepoAudit now checks a bundled Semgrep policy for Python, JavaScript, TypeScript, Go and Rust. Static rules retain multiple source positions with bounded evidence, cache validation and explicit truncation. Scanner receipts distinguish projected input from observed file coverage. Deep analysis follows additional aliases, parameters, fields, wrappers and guarded returns. CodeQL participates in correlation before optional AI Review. AI stays disabled by default.

JSON adds location fingerprints, path references, uncertainty, database status and rule provenance. SARIF retains v1 fingerprints and adds v2. The [migration guide](docs/v0.3.0/report.md) explains compatibility and the [security acceptance report](docs/v0.3.0/acceptance.md) records measured outcomes and limitations.

## v0.2.11

Finding Review adds redacted shell and IR evidence with one optional context expansion. Explicit `--independent` samples security controls under the same provider and budget. Local preview reports request sizing, selection and redacted packets. Static Rules recognize additional source and build inputs and record per-file dispositions alongside raw coverage. Doctor distinguishes host discovery, activation and isolated prerequisites. [Pinned AnB comparison](docs/v0.2.11/comparison.md)

## v0.2.10

RepoAudit enters maintenance mode with this release. Maintenance covers bug fixes, security fixes, dependency updates and compatibility fixes.

Official scanners default to one worker. The trusted configuration supports bounded per-adapter timeouts. Reports retain sanitized execution and cleanup receipts. Native Linux acceptance exercises TypeScript AST extraction and SARIF import on pinned axios and esbuild revisions.

Large snapshots retain partial evidence under a configurable text budget and spool admitted text to bounded disk storage. Deep flow runs sensitive entries first and spends remaining work on other indexed functions. Reports expose scheduling gaps, scanner outcomes, advisory classification and evidence scope. Native TypeScript extraction admits a standalone Node executable into the sandbox. [Fixed-revision regression results](docs/v0.2.10/benchmark.md)

## v0.2.9

Validated native CodeQL 2.27.6 through bubblewrap 0.6.1 on an isolated Ubuntu 22.04 amd64 userspace under OrbStack. Version, extraction and query evaluation each exited 0. All four upstream fixture alerts were imported. The scan exited 1 for findings. [Linux execution receipt](docs/v0.2.9/linux-codeql.json)

Deep IR retains conditional path evidence through bounded branches and joins. Package manifests expose literal npm entries and indirect script chains. Added SSH agent signature, Keychain and browser store operations, refreshed the pinned Trivy DB, and isolated native CodeQL execution. The two former conditional misses now produce static paths. [Final acceptance](docs/static-audit/final/acceptance.md)

Expanded credential path, import, callback and HTTP/DNS/process tracking. Deep scans recognize single-command literal Shell uploads. Generic adapters reject malformed empty results, Trivy reports overdue refreshes, and CI can select coverage-first exit codes with `--strict-exit`. Restricted archive decompression and tool selection on local targets. [Measured outcomes and limitations](docs/static-audit/report.md)

## v0.2.8

Import CodeQL SARIF with ordered evidence paths in JSON and HTML, or run a prepared JS/TS CodeQL bundle offline. Reports merge matching CodeQL and RepoAudit DOM writes when the source operation can be identified precisely, retaining both scanners’ evidence and severity. [Usage and frozen-fixture acceptance](docs/v0.2.8/release-notes.md)

## v0.2.7

Trace browser window names, narrowly constrained HTML text branches, verified Relay callback-to-state updates and Location stringification. The 43-sink development set gained 11 detections with zero false positives. The separate 26-sink validation set had 1 true positive, 0 false positives, 4 true negatives and 21 false negatives. [Per-stage results and remaining misses](docs/v0.2.7/release-notes.md)

## v0.2.6

[Release notes, benchmark outcomes and next-version roadmap](docs/v0.2.6/release-notes.md)

Add static evidence for untrusted values in HTML execution contexts, credential-bearing Go HTTP errors and nonexclusive temporary storage operations. Preserve partial paths and distinguish unresolved markup capabilities. The dependency assessment records scanner completion and advisory scope. Shell evidence can disclose a standard path category without disclosing the service basename.

Bounded JavaScript argument and return propagation preserves known source provenance. The original external benchmark remained at 0/8 and the new frozen corpus scored 0/2. Manual citation review confirmed both results.

AI accounting distinguishes cache reads and writes, reasoning tokens, remaining admission capacity and estimated usage cost. Price provenance and complete applicable usage are required for dollar estimates. Experimental AI remains opt-in. [Four-way regression and independent benchmark](docs/v0.2.6/validation.md)

## v0.2.5 (source update)

OpenAI Chat Completions and Responses use their respective output limits, strict structured output and explicit storage settings. Fatal provider errors stop pending reviews. Reports separate transport, citation validation, semantic classification and token usage. Existing provider endpoints and CLI opt-in behavior remain compatible.

Evidence packets now include bounded enclosing-function lines, actual Go requirement declarations, observed imports and advisory range events when available. The local gate records withheld candidates. The persistence rule skips Go import and package declarations. Go flow analysis traces selected concrete receivers and request-to-process paths. [Fixed-revision comparison and limitations](docs/v0.2.5/validation.md)

## v0.2.4

Fix Trivy SchemaVersion 2 reports that omit the optional Results array and scan npm development dependencies with the existing offline sandbox. Report unsuccessful execution, partial parsing, missing targets and invalid output separately. Preserve valid advisory records on partial parses.

Trace npm lockfile paths, workspace links, package versions and literal build commands. Reports distinguish official severity from development, build, test and application runtime exposure. The pinned LingoTap audit retained 13 advisory identities with 26 scanner observations and classified the audio decoding operation separately. AnB and Navop regression evidence is documented in the [validation report](docs/v0.2.4/validation.md).

Experimental AI Review displays findings, evidence, model-reported confidence, explanations and validation outcomes. Reports separate requests, rejections and reported usage. AI remains opt-in and has no authority over deterministic risk ratings. Release artifact inclusion remains unverified.

## v0.2.3

Scans now require an explicit `--ai` flag to contact the configured model provider. The default scan runs static analysis even when the provider is configured and sending is authorized. Existing `--no-ai` invocations continue to work. Use `--ai` with standard or deep scans. Combining it with `--no-ai` or `--offline` produces a CLI error.

Use `--ai --model MODEL` to override the model for a single scan at the configured endpoint. Provider authorization, token and request budgets, and optional cost limits still apply. With a USD cap, configure the alternate model's input and output prices first. AI Review remains experimental and its annotations are for human review only.

## v0.2.2

GitHub acquisition errors now identify the request stage, host, HTTP status, retry policy and sanitized response metadata. Transient gateway, throttling and connection failures receive up to two retries within the acquisition budget. Optional metadata failures are recorded with the reviewed snapshot. An explicitly configured GITHUB_TOKEN is confined to the GitHub API for public repository audits. Redirects remain disabled.

Use `repoaudit --version` to identify the installed distribution and `--progress` to locate the active stage. Existing report files are detected before acquisition and protected against concurrent creation. AI Review remains experimental and disabled by default.

The reported v0.2.1 HTTPStatusError did not recur during the investigation. Anonymous revision, archive and five metadata probes returned HTTP 200 without redirects. Real deep scans of AnB by HEAD and pinned commit produced HTML and JSON at `ec5c1c5864ae5f8220753824e782d3807925faf4`. All six scanners completed. Scorecard reported an unscored check.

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
