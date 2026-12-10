# RepoAudit

RepoAudit is an evidence-driven CLI for reviewing malicious behavior and software supply chain risks in third-party source. It locates sensitive operations, follows selected data paths, and optionally asks a model to annotate cited evidence. Start with the [Navop v0.2 audit](docs/v0.2/navop.html) or the [Chinese guide](README_CN.md).


```sh
repoaudit scan https://github.com/owner/repo
```

Install from a trusted checkout with `uv sync --locked` and use `uv run repoaudit`, or install the locally built wheel with `uv tool install dist/repoaudit-0.2.2-py3-none-any.whl`. AI is disabled by default. The four decisions at the top of each report distinguish malicious behavior, vulnerability risk, supply chain integrity and audit completeness. A critical dependency match retains its official severity even when production inclusion and vulnerable-function reachability are unknown. A source-only run leaves release integrity unverified. RepoAudit helps detect suspicious and potentially malicious behavior through static analysis and evidence-driven review. It cannot prove that arbitrary software is completely safe. [Third Navop audit](docs/hardening/navop.html) · [Release notes](CHANGELOG.md)

**Experimental AI Review is off by default and reserved for human review.** On seven independent snippets, citations validated in 7/7 responses and the model matched the semantic label in 4/7. It added no confirmed Navop finding. [Static report](docs/hardening/navop.html) · [Static + AI](docs/hardening/navop-with-ai.html) · [Quality and cost](docs/hardening/semantic-results.json)

### Advisory accuracy in v0.2.1

Open the [AnB comparison](docs/v0.2.1/comparison.md) for an example where a HIGH official advisory matches the Go module version but the observed imports differ from the affected packages. Reported aliases, scanner-specific versions, scores and record provenance remain available in JSON. Effective application exposure can remain UNDETERMINED. Function-entry coverage counts visited bodies; unresolved calls, unsupported constructs and budget events have separate counters. Scorecard reports process completion and individual check applicability separately. A completed run with only unscored checks has aggregate SKIPPED coverage. Gitleaks test signals require content evidence for synthetic classification. No credentials are validated against live services.

Use `repoaudit --version` to identify the installation and `scan --progress` for acquisition and scanner stages. Public GitHub requests are anonymous by default. An explicit `GITHUB_TOKEN` authenticates API requests after selecting a GitHub target. RepoAudit checks repository visibility before resolving the revision and downloads the SHA-addressed archive anonymously. Redirects and environment proxies are disabled. Transient errors receive up to two bounded retries. Optional metadata failures appear under `metadata.http_failures`. Choose a new output path for each report.

## Run

Use Python 3.12+ and uv. Run the CLI from this trusted installation. Pass the target as an argument. Running a package manager inside an untrusted project may load that project's configuration.

```sh
uv sync --locked
uv run repoaudit doctor
uv run repoaudit scan ./tests/fixtures/suspicious --no-ai
uv run repoaudit scan ./tests/fixtures/benign --offline
uv run repoaudit scan https://github.com/feigeCode/navop --ref b8b0c3e3614da0b5e18b6deefea678602cb1794b --level deep --official-scanners --no-ai --format json --output report.json
uv run repoaudit scan ./tests/fixtures/benign --format html --output ./report
uv run repoaudit diff old.json new.json
uv run repoaudit history
uv run repoaudit config init
```

Formats are terminal, json, markdown, html and sarif. An extensionless output path creates a directory. Existing report files are protected from overwrite. Exit 0 means the audit produced a result. In CI, evaluate the JSON status **and** the individual checks. Acquisition errors return exit 2.

## Reading the evidence

| Level | Coverage |
| --- | --- |
| quick | Inventory, available repository metadata, literal endpoints, first YAML rule match per file and rule |
| standard (default) | Adds dependency declarations, Python AST flows, configured external scanners and optional semantic review |
| deep | Adds Tree-sitter IR and bounded instruction, parameter and return propagation across supported Python, Rust, JS, TS and Go functions |

A finding cites its path, one-based line and SHA256 of the UTF-8 evidence line without its line ending. Endpoint discovery collects hostnames from HTTP(S) and WebSocket literals, including documentation. Each hostname has up to four file citations. A URL reference does not establish a connection. Binary files, skipped files and limits appear separately.

A verified path connects a source-derived value to a modeled sink. Check the ordered evidence, verification label, consent and destination. Capabilities and findings have separate lists. Unknown calls, large files, branches and dynamic dispatch limit coverage. The per-dimension counts state their units. Read the [flow model](docs/data-flow.md) and [architecture](docs/architecture.md).

HIGH or CRITICAL findings produce HIGH_RISK. MEDIUM produces REVIEW_REQUIRED. Without those findings, missing checks, parse failures or skipped files produce INCOMPLETE within the selected scope. Otherwise the result is NO_SIGNIFICANT_FINDINGS. The MVP never promotes a rule or model response to MALICIOUS_BEHAVIOR_CONFIRMED. No numeric safety score is used.

## Acquisition and privacy

Remote audits resolve a public GitHub ref to a SHA and read a bounded source ZIP at that SHA. Metadata includes an author sample from up to 20 commits, five releases, the signing result reported by GitHub, and the available default branch protection flag. Record fields marked Unknown separately from negative evidence. Export attributes can omit source from archives. Submodule contents, LFS objects and release assets are outside the archive audit.

A local Git **root** uses committed content, including a selected tag or ref. It copies only supported Git objects into a private temporary database and runs system Git plumbing without the target's config, alternates, hooks, helpers or checkout. Uncommitted edits are outside that audit. Linked worktrees, alternates-only stores and hard-linked object files are unsupported. A standalone directory (including a fixture directory) receives a deterministic synthetic Git commit identifier over the reviewed text. This identifier describes a snapshot, not a published revision.

Local traversal uses directory descriptors and skips symlinks, special files, hard links and credential paths. Limits include 30,000 inventory entries, 1 MiB per text file, 128 MiB of accepted text, a 128 MiB compressed archive, 512 MiB declared expansion, and a seven-minute CLI deadline. A local Git object store is capped at 256 MiB. Python AST coverage has an independent size and node budget. Scanner containers receive a disposable read-only text projection. The target is never built, tested, installed or launched.

State lives under `~/.repoaudit/`. Set `REPOAUDIT_HOME` to a trusted private directory to override it. SQLite keeps history and deterministic rule offsets keyed by repository, revision, rule digest, file digest, engine, Python version and audit configuration including scanner images and model settings. External scanners rerun. An optional time-bounded response cache stores validated model annotations. Raw source, scanner stdout and provider responses are not stored in SQLite. There is no telemetry.

## External scanners

Prepare the published digest-pinned catalog explicitly with `uv run tools/prepare_scanners.py --images --trivy --osv`. Use `repoaudit doctor --official-scanners` to check the local images. Add `--official-scanners` to a scan for this profile. The Docker client uses a local Unix socket. Containers are non-root, offline, resource-limited and read-only. The six adapters were exercised on synthetic input and Navop. Setup, local Linux binary pins and database provenance appear in the [scanner guide](docs/scanner-integration.md).

Missing configuration is NOT_AVAILABLE. Errors, unusable results and timeouts are FAILED. Disabled checks are SKIPPED. Completed checks are PASS or FINDINGS. JSON parsers normalize findings, validate locations and retain the source-line digest and scanner-output digest. Dependency scanner entries may only identify a manifest, anchored at line 1. Actual pinned image compatibility and database freshness need validation before relying on a deployment. The temporary projection omits dotfiles and scanner configuration. Raw scanner artifacts are not retained.

## Optional semantic review

The following CLI examples apply to `main` after the v0.2.2 release tag. Run `repoaudit config init` once and edit the printed config file. For official OpenAI set `provider = "openai"`, `endpoint = "https://api.openai.com/v1/chat/completions"`, your model and budget, and `allow_send = true`. Supply the API key through the `OPENAI_API_KEY` environment variable.

```sh
repoaudit scan TARGET                         # Static, including with a configured provider
repoaudit scan TARGET --ai                    # Use the configured model and limits
repoaudit scan TARGET --ai --model MODEL      # Use another model at the same endpoint
```

`--no-ai` explicitly selects the default static scan. `--ai` requires standard or deep mode and conflicts with `--no-ai` and `--offline`. With a USD cap, configure the alternate model's rates under `[model_pricing."MODEL"]` using `input_usd_per_million` and `output_usd_per_million`. All requests, including retries, share the configured limits.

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

Use OPENAI_API_KEY or ANTHROPIC_API_KEY for the corresponding official host. Custom services use REPOAUDIT_PROVIDER_KEY. HTTPS is required except for loopback HTTP. Review the destination and exact candidate payloads with `repoaudit scan TARGET --preview-ai --format json`. The preview sends no provider requests. Each packet contains the primary snippet and up to twelve bounded citations, including available purpose, candidate declaration and data-flow evidence. Provider settings support context_window, max_input_tokens, max_tokens, max_requests, candidates, concurrency, retries, requests_per_minute, timeout and token_budget. Set cost_budget_usd with input_usd_per_million and output_usd_per_million for a price-dependent reservation ceiling. Set response_cache_seconds to enable reuse. Preview shows candidate packets; admission limits can reduce actual sends. The budget conservatively reserves input bytes plus output tokens. Secret redaction cannot guarantee detection of every sensitive value. Use `--offline` for local-only operation, including disabling local model calls.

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
