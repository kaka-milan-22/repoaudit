# Navop static re-audit

Both audits describe feigeCode/navop at b8b0c3e3614da0b5e18b6deefea678602cb1794b. The baseline remains in docs/examples. The combined JSON distinguishes the automated run from two independently reviewed flows in metadata.analyst_review. Target code, installation scripts and binaries were never executed.

| Measure | Baseline | Re-audit |
| --- | --- | --- |
| Assessment | REVIEW_REQUIRED | HIGH_RISK |
| Text files / rule-scanned | 3,149 / 2,573 | 3,149 / 2,573 |
| External tools completed | 0 of 6 | 6 of 6 |
| CRITICAL / HIGH / MEDIUM / LOW / INFO | 0 / 0 / 11 / 0 / 269 | 10 / 20 / 53 / 15 / 95 |
| Referenced domains | 124 | 124 |
| LLM | Disabled | Disabled |
| Rust data flow | Unsupported | Bounded static analysis and selected manual review |

Of the 193 findings, 148 are dependency records. The verdict reflects the severity of offline advisory matches; reachability, exploitability and malicious intent were not established. The tools inspected the same commit with different coverage. The new report separately inventories 251 capabilities. Semgrep PASS applies to its narrow trusted rule set. Syft PASS records inventory completion. Gitleaks, Trivy, OSV-Scanner and Scorecard returned findings. Scorecard inspected local files only.

## Source evidence

In crates/core/src/cloud_sync/supabase.rs the access token enters at line 147. Lines 153–156 select its first 20 bytes or the entire shorter token. Lines 158–160 pass the result to INFO logging. This manually verified static path is recorded as RA-REVIEW-LOG (MEDIUM). Replace token content with a request identifier. Runtime log configuration, persistence, readers and onward transmission are unknown. [Pinned source](https://github.com/feigeCode/navop/blob/b8b0c3e3614da0b5e18b6deefea678602cb1794b/crates/core/src/cloud_sync/supabase.rs#L147)

The refresh token at line 332 enters RefreshRequest at 341, post_json at 345, serialization and request construction at 518–521, and the injected HTTP client's send at 290. The project URL comes from configuration (226). This partial path fits an authentication refresh operation. The concrete transport, destination reached and user authorization remain unresolved.

| Focus | Evidence in the pinned tree | Interpretation |
| --- | --- | --- |
| Credential Vault | crates/core/src/storage/credential_vault/resolver.rs:17–40 | Resolves credentials by connection type. Additional consumers require tracing. |
| SSH keys | crates/ssh/src/ssh.rs:1197 and :1136 | Local key loading and public-key authentication have an expected SSH purpose. |
| Database passwords | crates/db/src/mysql/connection.rs:328–331 | Configured password and host enter the MySQL client builder. Inspect transport policy separately. |
| Master key | crates/core/src/cloud_sync/master_key_reencrypt.rs:65–71 | Old and new keys enter a re-encryption operation. Further transmission was not established. |
| LLM client | crates/llm-connector/src/client.rs:82–83 | Provider receives configured key and base URL. Downstream routing is a separate boundary. |
| Updates | crates/app_kit/src/update/download.rs:277–285 | Asset hash comparison observed. Publisher identity and source equivalence are unverified. |
| Extension runtime | crates/extension-runtime/src/extension/manifest/security.rs:4 and :29 | Permission declarations alone leave enforcement at execution sites unresolved. |
| Public MCP | crates/public_mcp/src/server.rs:20–26 | Loopback listener and token supplied to accept task. Per-route authorization remains unverified. |
| Release workflow | .github/workflows/release.yml:99 | Tag-referenced action. File inspection cannot establish current branch protection or hosted policy. |

Of 14 Gitleaks records, three reviewed lines are private-key format markers: documentation in crates/core/src/storage/credential_vault/keygen.rs:23, a generated-header assertion at :159, and header construction in crates/ssh/src/ppk.rs:419. These lines do not establish an embedded private key. The report retains the original scanner records.

## Coverage limits

All 121 baseline clues were joined by file, line and digest. 120 have no established sink. One reaches a local command argument in a test (crates/navop_app/tests/product_dependency_isolation.rs:45–46). Across the entire repository the automated engine emitted 120 heuristic, 39 unresolved and one partial flow. Manual review added one verified logging path and one partial HTTP path. No external recipient of unauthorized credential transfer was established.

The parser processed 2,342 of 2,352 eligible files. Nine were skipped and one failed. The flow engine visited 1,703 of 41,146 indexed functions as entry bodies. The highest-value next step is to resolve concrete Rust HTTP implementations and their callers, then validate advisory reachability against the affected build configurations. Runtime analysis and release binary verification were outside this source audit.
