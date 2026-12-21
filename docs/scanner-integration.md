# Scanner preparation and execution

## Offline data and failures

Run `uv run --frozen repoaudit doctor --official-scanners` before use. For an explicit online preparation step in a separate trusted environment, review and pin the new Trivy DB artifact digest in the trusted catalog, then run `uv run --frozen tools/prepare_scanners.py --trivy --osv` with the trusted images already present. Re-preparing the same digest will reuse the same Trivy snapshot. Verify the resulting metadata, OSV manifest and file hashes, transfer only the reviewed databases to the matching private state and check doctor again offline. Keep historic snapshots for reproducibility. No scan downloads an update.

A deadline at or before the audit yields UPDATE_OVERDUE. WITHIN_UPDATE_WINDOW describes the recorded schedule only. An invalid or missing window remains UNKNOWN. Inspect `metadata.database_freshness` alongside the raw check and any DATABASE_STALE receipt. Failed scans and timeouts take precedence over freshness in analysis status. NO_FINDINGS needs an analyzed receipt. A clean exit with unconfirmed file coverage remains PARTIAL_ANALYSIS.

Semgrep diagnostic records point into `metadata.scanner_projection.files`. For PartialParsing the first reported region is retained where available. No source or diagnostic message is copied. An independent Scorecard replay may set `scanner_timeouts = { scorecard = 90 }` in trusted settings for large repositories. Retain the original timeout and both receipts. This setting does not change scanner isolation.


The six official image references, version labels and Trivy DB artifact digest are in [scanner-lock.json](../src/repoaudit/scanner-lock.json). The reference used for each pull was formed after comparing the registry manifest's SHA256 with Docker-Content-Digest. Publisher namespaces were checked against upstream projects. These checks establish the fetched manifest identity. This run did not independently verify publisher signatures.

Run preparation from the trusted checkout. It accepts no target repository. The second command checks the local daemon for the exact catalog images. Scanning never pulls missing tools.

```sh
uv run tools/prepare_scanners.py --images --trivy --osv
uv run repoaudit doctor --official-scanners
uv run repoaudit scan ./tests/fixtures/scanners --offline --no-ai --official-scanners
REPOAUDIT_INTEGRATION_STATE="$HOME/.repoaudit" uv run pytest tests/integration/test_official_scanners.py
```

Trivy preparation runs the official non-root image against its pinned DB artifact with network access and a disposable writable cache. OSV preparation downloads the official GCS archives for crates.io, npm, PyPI, Go and GitHub Actions using their object generations, checks the transfer checksum and records each SHA256 and update date. An explicit later OSV preparation refreshes these snapshots. Never refresh a database concurrently with a reproducibility run. Prepared databases persist in the user's private RepoAudit state.

Audit containers use `--pull=never`, a read-only root, a read-only source projection, UID/GID 65532, no network, all capabilities dropped, no-new-privileges, one CPU, 1 GiB RAM, 64 PIDs and individual timeouts. Only required prepared database directories are mounted read-only. The private tmpfs is bounded. There is no container mount for Docker, host credentials or the full repository. A local Linux ELF binary may replace the image entrypoint by setting `scanner_binaries.NAME.path` and `scanner_binaries.NAME.sha256` in trusted TOML in addition to the pinned scanner image. The executable is copied and verified before sandbox execution. On macOS this uses the Linux VM; host Mach-O binaries are only detected by doctor.

| Scanner | Official registry repository | Scope of real test |
| --- | --- | --- |
| Semgrep 1.189.0 | docker.io/semgrep/semgrep | [Pinned five-language policy](v0.3.0/semgrep.md), line and column receipts |
| Gitleaks 8.30.1 | ghcr.io/gitleaks/gitleaks | Synthetic marker, redacted JSON |
| Syft 1.57.2 | docker.io/anchore/syft | Identified pinned package and version |
| Trivy 0.77.0 | ghcr.io/aquasecurity/trivy | Manifest matches against offline DB |
| OSV-Scanner 2.7.1 | ghcr.io/google/osv-scanner | Offline ecosystem archive lookup |
| Scorecard 5.7.0 | ghcr.io/ossf/scorecard | Local Pinned-Dependencies check |

The real regression uses a fixture with a Python manifest, an inert eval example and a workflow reference. It checks output contracts and cited locations. The default unit suite uses mocks for failure modes. Digest, platform, DB timestamps and actual Navop results are available in [scanner results](v0.2/scanner-results.json). Semgrep PASS applies to the configured policy and reported scope. A partial parse preserves valid findings and reports incomplete execution. Gitleaks can flag formatting strings or examples. Dependency observations establish a match against the reported package/version. Production reachability requires separate evidence.

## Local CodeQL for JavaScript and TypeScript

`repoaudit scan ./project --offline --codeql` runs the local CodeQL bundle.
Place its executable on PATH. RepoAudit checks the bundled
`codeql/javascript-queries@2.5.2` manifest and selects
`codeql-suites/javascript-code-scanning.qls` with the default threat model.
It copies acquired JS/TS sources into a private temporary directory, extracts
with `--build-mode=none`, and analyzes with downloads disabled. The projection
excludes project manifests, dependencies and build configuration. The scanner
timeout in config.toml applies to each command. The CodeQL check records the
CLI version and distinguishes missing tools, failed stages, timeout and empty
results. Source extraction can differ from scanning a full checkout.

`repoaudit scan ./project --offline --codeql-sarif ./results.sarif` imports an
existing report. Select one CodeQL mode per scan. Use `--format json` or
`--format html` with `--output PATH` for either mode.

Both modes correlate a CodeQL `js/xss` finding with an evidenced
`RA-DOM-CONTEXT` HTML fragment write when the snapshot path and line digest
match and the reported columns exactly span the sole simple innerHTML or
outerHTML assignment operand. Ambiguous operations and distinct CodeQL paths
remain separate. Each merged finding carries both observations and their ordered
paths. JSON records raw SARIF counts under `metadata.codeql_sarif` and display
counts under `metadata.cross_scanner_dedup`.

## Doctor in v0.2.11

Compare `repoaudit doctor` with `repoaudit doctor --official-scanners`. The first evaluates trusted configuration. The second applies the catalog for this invocation, retaining disabled entries and executable overrides. Host PATH reports discovery only. The scanner executable found there is never launched. Enabled means selected by configuration for standard/deep scans. AVAILABLE means the exact digest-pinned Linux image was inspected locally and required files were found. Catalog versions come from the lock. Doctor flags a past Trivy NextUpdate alongside AVAILABLE. It does not execute scanners, test emulation or independently establish database freshness.

| Status | Next check |
| --- | --- |
| NOT_CONFIGURED | Select the official catalog or configure a digest pin |
| DISABLED / NOT_REQUESTED | Check disabled_scanners and scan level |
| NOT_INSTALLED | Check the Docker CLI or configured override path |
| IMAGE_NOT_FOUND | Prepare the exact digest in a separate trusted step |
| VERSION_MISMATCH / UNSUPPORTED_PLATFORM | Check override SHA256, Linux ELF and Linux image OS |
| DATABASE_MISSING | Check Trivy db and metadata or OSV manifest and five archives |
| EXECUTION_FAILED | Check daemon socket access, private state and inspection errors |

The scan keeps legacy NOT_AVAILABLE and SKIPPED statuses with activation detail in `execution_status`. Once attempted, inspect `failure_reason`, `suggested_remediation` and `metadata.scanner_attempts`. Neither doctor nor scan performs preparation.

## v0.3.0 file receipts

Read [the input manifest and per-scanner status contract](v0.3.0/projection.md) with the [JSON migration guide](v0.3.0/report.md). The catalog Semgrep adapter asks for file dispositions and disables implicit test/vendor ignores. Source files prefixed with tool names can be projected. Scanner control files remain isolated. The CLI does not honor the target's Docker context. If the system socket is absent on macOS, preparation and scanning can use the current user's local OrbStack socket.
