<p align="center">
  <img src="docs/assets/repoaudit.svg" width="96" height="96" alt="RepoAudit">
</p>

<h1 align="center">RepoAudit — Repository Security Auditor</h1>

<p align="center">Run SAST, SCA and Secret Scanning against a pinned revision. Use the evidence and coverage gaps in CI to review and remediate findings.</p>

<p align="center"><a href="https://github.com/kaka-milan-22/repoaudit/releases/tag/v0.3.0">Download v0.3.0</a> · <a href="#installation">Installation</a> · <a href="docs/v0.3.0/acceptance.md">Acceptance report</a> · <a href="docs/threat-model.md">Threat model</a></p>

<p align="center"><sub>Python 3.12+ · macOS arm64 · Linux amd64 · <a href="LICENSE">MIT License</a></sub></p>

<p align="center"><strong>English</strong> · <a href="README_CN.md">简体中文</a></p>

## Detection quality · v0.3.1 candidate

Use the [paired results](docs/v0.3.1/readiness.md) to decide where this candidate helps in CI. The released installation below still points to v0.3.0. For the candidate, run from this trusted checkout with `uv run --frozen repoaudit scan ./project --offline --no-ai --official-scanners --level deep --format json` after scanner preparation.

Deep mode traces selected HTTP request values to specific operations in [Python](docs/v0.3.1/python.md), [Go](docs/v0.3.1/go.md) and [Rust](docs/v0.3.1/rust.md). Review both `findings` and constrained scanner signals in `capabilities`. Cross-check `flow_indices`, `evidence_class`, `metadata.coverage_gaps` and `metadata.scanner_coverage` before making a CI decision. This is supplementary evidence for review. A clean report cannot establish safety.

## What's new in v0.3.0

Run `repoaudit scan ./project --offline --no-ai --official-scanners --level deep --format json` after [preparing the scanner images and databases](docs/scanner-integration.md). Semgrep uses a bundled, digest-checked [five-language policy](docs/v0.3.0/semgrep.md). The scan never downloads rules. [File receipts](docs/v0.3.0/projection.md) separate the input mount from observed analysis and show where coverage is unknown.

Static rules retain multiple positions, including repeated text on the same line. [Rule limits](docs/v0.3.0/rules.md) and [IR barriers](docs/v0.3.0/ir.md) remain visible. CodeQL results participate in correlation and deduplication before optional AI Review. AI stays off by default. See [the report migration guide](docs/v0.3.0/report.md) and [paired measurements and remaining gaps](docs/v0.3.0/acceptance.md).

RepoAudit is a Repository Security Auditor. For your own projects, SAST, SCA and Secret Scanning provide file, line and dependency evidence for CI integration and remediation. For unfamiliar repositories, the findings support manual investigation. Independent benchmarks found that the available evidence cannot reliably identify unknown malware or support automatic production approval. Malware detection research continues independently of product releases. [Research record and decision](docs/research/malware-detection.md)

### Practical use cases

| Scenario | What RepoAudit helps you review |
| --- | --- |
| Unfamiliar open-source repositories | Suspicious data flows, external destinations, vulnerabilities and supply chain risks |
| MCP servers and AI agents | Sensitive file access, command execution capabilities and possible data exfiltration |
| Your own projects and AI-generated code | Security regressions and unsafe implementation patterns |
| Dependency or project upgrades | Changes in findings and risk indicators between revisions |
| CI/CD | Evidence-based security review before merging or releasing, with explicit checks for incomplete coverage |

Sensitive assets worth protecting include SSH private keys, kubeconfig files, cloud credentials, GitHub tokens, LLM API keys, wallet private keys and local vaults. These are examples of the threat model, not a guarantee that every access pattern is detectable.

### Recommended workflow

1. Inspect the repository with a local static scan at a specific revision.
2. Review findings, evidence, data-flow paths and audit completeness. Use optional AI Review for additional context, subject to explicit consent.
3. Reject or investigate unresolved serious risks. If the evidence is acceptable, validate in an isolated environment with least privilege before granting access to real credentials.

RepoAudit does not build, install, test or launch the target. Static analysis cannot reliably detect every backdoor, obfuscated payload or runtime download, and source inspection does not prove release binaries match the reviewed source. A clean report is not a safety guarantee. See the [threat model](docs/threat-model.md).

## Audit preview

The AnB audit at `ec5c1c5` illustrates how to read the report. Two scanners returned eight observations about the same Go module. Four advisory identities remained after matching official aliases. The highest official severity was HIGH. The application imports `argon2` and `sha3`; the advisories name `ssh` and `openpgp`. Transitive reachability remained unknown.

| Assessment | Recorded result |
| --- | --- |
| Malicious behavior | `NO_CONFIRMED_BEHAVIOR` |
| Vulnerability risk | `HIGH` |
| Supply chain integrity | `UNVERIFIED` |
| Audit completeness | `PARTIAL` |

The report recommends isolated evaluation. Static analysis cannot establish that arbitrary software is safe. [AnB JSON](docs/v0.2.1/anb.json) · [Evidence and comparison](docs/v0.2.1/comparison.md)

## Installation

Install the release wheel with uv, then check the installed version.

```sh
uv tool install https://github.com/kaka-milan-22/repoaudit/releases/download/v0.3.0/repoaudit-0.3.0-py3-none-any.whl
repoaudit --version
```

From a trusted RepoAudit checkout, use `uv sync --locked` and prefix commands with `uv run`. Run the CLI outside the repository being audited.

## First scan

Pass a public GitHub URL or a local directory. The default scan runs static analysis. Add `--ref` to revisit a particular revision.

```sh
repoaudit scan https://github.com/owner/repo
repoaudit scan ./local-project --offline
repoaudit scan https://github.com/kaka-milan-22/AnB --ref ec5c1c5864ae5f8220753824e782d3807925faf4 --level deep --format html --output anb.html
```

Reports support terminal, JSON, Markdown, HTML and SARIF. Choose a fresh output path for each run. With `--codeql` or `--codeql-sarif`, scan exits 0 for NO_SIGNIFICANT_FINDINGS, 1 for HIGH_RISK or REVIEW_REQUIRED, and 2 for INCOMPLETE or an audit error. Findings take priority when a check also fails. Inspect audit_completeness and check statuses for coverage gaps. Other scan modes return 0 when a report is produced. Use `repoaudit history` to list runs and `repoaudit diff old.json new.json` to compare two reports.

## Reading the evidence

npm lockfile reports show installed paths, observed production/development and build-script references, and separate environment exposures. Trivy includes development dependencies. A critical dependency advisory does not establish that the deployed application is directly exploitable. The Experimental AI Review section separates validated citations, rejected annotations, provider failures and reported usage. [Pinned repository comparison](docs/v0.2.4/validation.md)

RepoAudit v0.2.6 adds bounded checks for markup injection, credential-bearing HTTP errors and predictable temporary storage. The three reported regressions were recovered on the vulnerable revision; the external held-out set exposed substantial recall gaps. [Detection evidence and benchmarks](docs/v0.2.6/validation.md) · [Detection rules](docs/detection-rules.md)

| Level | Coverage |
| --- | --- |
| quick | Inventory, available repository metadata, literal endpoints, first YAML rule match per file and rule |
| standard (default) | Adds dependency declarations, Python AST flows, configured external scanners and optional semantic review |
| deep | Adds Tree-sitter IR and bounded instruction, parameter and return propagation across supported Python, Rust, JS, TS and Go functions |

A finding cites its path, one-based line and SHA256 of the UTF-8 evidence line without its line ending. Endpoint discovery collects hostnames from HTTP(S) and WebSocket literals, including documentation. Each hostname has up to four file citations. A URL reference does not establish a connection. Binary files, skipped files and limits appear separately.

A verified path connects a source-derived value to a modeled sink. Check the ordered evidence, verification label, consent and destination. Capabilities and findings have separate lists. Unknown calls, large files, branches and dynamic dispatch limit coverage. The per-dimension counts state their units. Read the [flow model](docs/data-flow.md) and [architecture](docs/architecture.md).

HIGH or CRITICAL findings produce HIGH_RISK. MEDIUM produces REVIEW_REQUIRED. Without those findings, missing checks, parse failures or skipped files produce INCOMPLETE within the selected scope. Otherwise the result is NO_SIGNIFICANT_FINDINGS. The MVP never promotes a rule or model response to MALICIOUS_BEHAVIOR_CONFIRMED. No numeric safety score is used.

## Acquisition and privacy

Public GitHub acquisition is anonymous by default. Set `GITHUB_TOKEN` explicitly for API access. Archive downloads remain anonymous. Use `--progress` to see the current stage. Optional metadata failures are recorded under `metadata.http_failures`.

Remote audits resolve a public GitHub ref to a SHA and read a bounded source ZIP at that SHA. Metadata includes an author sample from up to 20 commits, five releases, the signing result reported by GitHub, and the available default branch protection flag. Record fields marked Unknown separately from negative evidence. Export attributes can omit source from archives. Submodule contents, LFS objects and release assets are outside the archive audit.

A local Git **root** uses committed content, including a selected tag or ref. It copies only supported Git objects into a private temporary database and runs system Git plumbing without the target's config, alternates, hooks, helpers or checkout. Uncommitted edits are outside that audit. Linked worktrees, alternates-only stores and hard-linked object files are unsupported. A standalone directory (including a fixture directory) receives a deterministic synthetic Git commit identifier over the reviewed text. This identifier describes a snapshot, not a published revision.

Local traversal uses directory descriptors and skips symlinks, special files, hard links and credential paths. Limits include 30,000 inventory entries, 1 MiB per text file, 128 MiB of accepted text, a 128 MiB compressed archive, 512 MiB declared expansion, and a seven-minute CLI deadline. A local Git object store is capped at 256 MiB. Python AST coverage has an independent size and node budget. Scanner containers receive a disposable read-only text projection. The target is never built, tested, installed or launched.

State lives under `~/.repoaudit/`. Set `REPOAUDIT_HOME` to a trusted private directory to override it. SQLite keeps history and deterministic rule offsets keyed by repository, revision, rule digest, file digest, engine, Python version and audit configuration including scanner images and model settings. External scanners rerun. An optional time-bounded response cache stores validated model annotations. Raw source, scanner stdout and provider responses are not stored in SQLite. There is no telemetry.

## External scanners

Prepare the published digest-pinned catalog explicitly with `uv run tools/prepare_scanners.py --images --trivy --osv`. Use `repoaudit doctor --official-scanners` to check the local images. Add `--official-scanners` to a scan for this profile. The Docker client uses a local Unix socket. Containers are non-root, offline, resource-limited and read-only. The six adapters were exercised on synthetic input and Navop. Setup, local Linux binary pins and database provenance appear in the [scanner guide](docs/scanner-integration.md).

Missing configuration is NOT_AVAILABLE. Errors, unusable results and timeouts are FAILED. Disabled checks are SKIPPED. Completed checks are PASS or FINDINGS. JSON parsers normalize findings, validate locations and retain the source-line digest and scanner-output digest. Dependency scanner entries may only identify a manifest, anchored at line 1. Actual pinned image compatibility and database freshness need validation before relying on a deployment. The projection retains eligible hidden inputs and isolates scanner configuration. Raw scanner artifacts are not retained.

## Optional semantic review

**Experimental AI Review is opt-in and intended for human review.** On seven independent snippets, all seven citations validated and four semantic classifications matched the labels. [Evaluation and cost](docs/hardening/semantic-results.json)

RepoAudit supports both OpenAI Chat Completions and Responses. Preview the redacted packet before enabling remote processing. Reports separate API execution, citation validation and effective classification. [Provider configuration](docs/semantic-review.md) · [Pinned audit and measured usage](docs/v0.2.5/validation.md)

Run `repoaudit config init` once and edit the printed config file. For official OpenAI set `provider = "openai"`, `endpoint = "https://api.openai.com/v1/chat/completions"`, your model and budget, and `allow_send = true`. Supply the API key through the `OPENAI_API_KEY` environment variable.

```sh
repoaudit scan TARGET                         # Static, including with a configured provider
repoaudit scan . --preview-ai --level deep --independent
repoaudit scan . --ai --level deep --independent --model gpt-6.2-sol
repoaudit scan TARGET --ai                    # Use the configured model and limits
repoaudit scan TARGET --ai --model MODEL      # Use another model at the same endpoint
```

`--no-ai` explicitly selects the default static scan. `--ai` requires standard or deep mode and conflicts with `--no-ai` and `--offline`. With a USD cap, configure the alternate model's rates under `[model_pricing."MODEL"]` using `input_usd_per_million` and `output_usd_per_million`. All requests, including retries, share the configured limits.

Finding Review can add one bounded evidence packet after an inconclusive classification. Optional `--independent` fills remaining candidate slots with security property checks even when there are no findings. It requires `--ai` for execution. Local `--preview-ai --independent` shows the plan without authorization or network access. All attempts share one budget. Independent results stay outside findings.

Compare `repoaudit doctor` and `repoaudit doctor --official-scanners` for host discovery, configured pins and available offline prerequisites. A host executable alone never enables a scanner. Static Rules retain the full text denominator alongside eligible files and reasons. Function visits do not measure resolved flows. [Coverage semantics](docs/data-flow.md)

Create the config and set the provider, full API endpoint, model and consent. OpenAI-compatible and Ollama use the chat completions interface. Anthropic uses the Messages interface. A sample local configuration follows.

```toml
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "your-installed-model"
allow_send = true
timeout = 45
max_tokens = 300
candidates = 8
concurrency = 2
token_budget = 16000
```

Use OPENAI_API_KEY or ANTHROPIC_API_KEY for the corresponding official host. Custom services use REPOAUDIT_PROVIDER_KEY. HTTPS is required except for loopback HTTP. Review the destination and exact candidate payloads with `repoaudit scan . --preview-ai --format json`. The preview sends no provider requests. Each packet contains the primary snippet and up to twelve bounded citations, including available purpose, candidate declaration and data-flow evidence. Provider settings support context_window, max_input_tokens, max_tokens, max_requests, candidates, concurrency, retries, requests_per_minute, timeout and token_budget. Set cost_budget_usd with input_usd_per_million and output_usd_per_million for a price-dependent reservation ceiling. Set response_cache_seconds to enable reuse. Preview shows candidate packets; admission limits can reduce actual sends. The budget conservatively reserves input bytes plus output tokens. Secret redaction cannot guarantee detection of every sensitive value. Use `--offline` for local-only operation, including disabling local model calls.

The provider has no tools. Project content and scanner output are untrusted. Annotations must match the cited redacted line exactly, pass a strict JSON schema and choose an allowed assessment. An invalid response becomes an Unverified Hypothesis. An annotation cannot delete findings, add commands or change severity. A matching citation establishes provenance only.

## Incremental and release checks

Diff compares rule and line fingerprints, literal domains, direct dependency declarations, selected permission and lifecycle indicators, binary paths, crypto and update indicators. A removed finding needs review when configurations or coverage differ. Dependency inventories currently cover selected npm, Cargo and pyproject declarations. Use `repoaudit verify-release ASSET --sha256 HEX` for an integrity check. A local Sigstore bundle, an independent trusted root, expected signer and issuer are required for signature verification. For GitHub SLSA v1 provenance also provide repository, workflow and commit. Source/binary equivalence requires additional evidence. See the [release verification example](docs/v0.2/release-verification.md).

## Verification and roadmap

```sh
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv audit --locked
uv build
uv export --locked --no-dev --format cyclonedx1.5 --output-file dist/sbom.cdx.json
```

Tests use synthetic data and reserved domains. Offline real scanner integration is opt-in. The [benchmark](docs/benchmark.md) describes its ground truth. See the [self review](docs/v0.2/self-audit.md), [threat model](docs/threat-model.md) and [Navop comparison](docs/v0.2/navop-review.md). Next priorities are branch-sensitive summaries, additional transport bindings and reproducible-build evidence. MIT licensed.

### Static scan outcome for CI

Use `repoaudit scan ./project --level deep --offline --no-ai --official-scanners --strict-exit --format json` with prepared scanner images and databases. The additive JSON field `scan_outcome` prioritizes incomplete coverage even when the report contains findings. With `--strict-exit`, PASS exits 0, FINDINGS_DETECTED exits 1, INCOMPLETE exits 2 and ERROR exits 3. CLI usage errors still exit 2. Existing clients retain their exit behavior without the flag. Inspect `findings`, `checks`, `assessment` and `dependency_assessment` alongside the outcome. A PASS applies only to the recorded static scope. [Audit results and reproducible commands](docs/static-audit/report.md)

Deep scans now retain branch evidence for bounded identifier/boolean conditions and follow literal npm script references, selected shell wrappers and implicit node-gyp inputs. Inspect `metadata.npm_lifecycle` for missing targets, unresolved commands and sink locations in selected files. A file selection does not prove its functions execute. Native `--codeql` uses a private JS/TS projection, macOS sandbox-exec or Linux bubblewrap at `/usr/bin/bwrap` with usable user namespaces. A missing sandbox or failed extraction yields incomplete coverage. SARIF import remains available independently. [Final security acceptance and native execution records](docs/static-audit/final/acceptance.md)

v0.2.9 also passed native CodeQL validation in Ubuntu 22.04 amd64 userspace on OrbStack with bubblewrap 0.6.1. Linux requires usable user namespaces. [Linux execution receipt](docs/v0.2.9/linux-codeql.json)

### Resource limits and coverage

Configure the trusted local configuration with `text_budget_mib` (1–512, default 128), `flow_seconds` (1–180, default 75), `flow_expressions` (1,000–8,000,000, default 2,000,000) and `scanner_parallelism` (1–6, default 1). Accepted text spills to an anonymous file above 8 MiB. A file that does not fit the remaining text budget appears in `skipped_files`; smaller subsequent files remain eligible. The inventory, per-file, archive and Git object limits still apply. Oversized or invalid archives can be rejected before a snapshot exists.

In JSON, `checks[].outcome` distinguishes TIMEOUT and NOT_APPLICABLE while retaining the legacy `status` and exit codes. CodeQL preflights its reviewed JS/TS projection. TypeScript extraction can use a standalone host Node executable staged read-only in the sandbox. OSV exit 128 with a verified no-source diagnostic and Trivy with zero reported targets both leave dependency coverage open. `finding_class` and `evidence_scope` group signals without overriding severity. Runtime scope describes a dependency declaration within its manifest. Use `assessment.malicious_behavior` for the independent behavior verdict. Inspect `metadata.ir_index_gaps`, `ir_entry_gaps`, `security_resolution` and `coverage_gaps` alongside the file counts.

With `scan --official-scanners`, containers run serially by default. In trusted local TOML, `scanner_parallelism = 2` enables two workers. The default timeout table is `scanner_timeouts = { gitleaks = 180, scorecard = 90 }`; an explicit table replaces it. Unlisted adapters use the global `timeout` (default 45 seconds). Each value accepts integer seconds from 1 through 180. The seven-minute CLI deadline still applies. Each attempted scanner has one sanitized execution and cleanup receipt under `metadata.scanner_attempts`. Inspect `checks[].outcome` before interpreting an empty result.
