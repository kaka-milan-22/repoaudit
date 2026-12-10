# v0.2.4 validation

All three comparisons used deep static analysis with AI disabled. Each pair used the same source commit, scanner image catalog and prepared offline databases. No target was installed, built or executed. After the anonymous GitHub API quota expired, the comparative runs verified the supplied SHA via GitHub CLI and used RepoAudit's bounded codeload downloader and normal ZIP validation. Optional hosted metadata was not refreshed. [Machine-readable comparison](results.json)

| Repository and revision | v0.2.3 | v0.2.4 |
| --- | --- | --- |
| LingoTap · `346dc82638a55bc0f163de718f01509deb14bf9d` | 13 OSV records, Trivy failed, one INFO decoding finding | 26 scanner observations grouped into 13 advisories. One audio capability. CRITICAL advisory risk, PARTIAL audit completeness. |
| AnB · `dc05c616a76648d9cdbc2a37b5df7fd23af9034f` | Zero advisory matches, two synthetic test secrets | Same assessment, classifications and all 15 flow records. The Go dependency at this revision differs from earlier AnB audit targets. |
| Navop · `b8b0c3e3614da0b5e18b6deefea678602cb1794b` | 148 advisory groups, 209 observations | 148 groups, 222 observations. All 196 original Rust observations and 135 Rust groups retained. All 160 flow records matched. |

For Navop the comparative report also includes the prior manual Supabase INFO logging finding. Its reviewed commit and source-line SHA256 at `crates/core/src/cloud_sync/supabase.rs:160` matched the v0.2.1 evidence. A fresh CLI scan does not automatically import earlier human findings.

## Trivy reproduction

At the LingoTap revision the original filesystem scan exited 0. stdout was a complete 229-byte SchemaVersion 2 JSON document, with no Results member. The scanner image was `ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`. The offline DB snapshot was `sha256:bc364e933436253723245cb7dc6361215fa70621864eeaf943c3859699b2a032`, updated 2026-12-10 at 01:14:34 UTC. The original user report did not supply a DB identifier for independent comparison.

The lockfile was present on the read-only source mount. The old adapter required Results during extraction. A control run changed only the Trivy argument `--include-dev-deps` and returned 323409 bytes of valid JSON, one lockfile target and 13 vulnerability records. The comparison preserved the sandbox, timeout and output cap. A valid report with zero targets now records SKIPPED coverage. A partially malformed report keeps validated rows and records FAILED with a rejection count.

## Exposure and model evidence

All 13 LingoTap advisories have development and build-command graph evidence. The path to shell-quote follows wxt, web-ext-run and fx-runner. The lock entries carry dev=true. Build-script references establish a dependency relationship. Actual vulnerable calls, access to CI secrets, release bundle inclusion and runtime impact remain unverified. The recommendation remains ISOLATED_EVALUATION_ONLY.

The TypeScript decoder at lib/reader.ts:56 feeds decodeAudioData. Both built-in provider URL literals are classified as configurable endpoints. Static analysis cannot establish that a user granted permission or that a request took place.

The supplied baseline counted 14 AI annotations. The three new audits incurred no model charges. The [separate MockTransport example](semantic-example.json) exercises the report and source-citation validator using the actual audio location. It does not measure real-model semantic accuracy. Artifact inspection is deferred. Verify release bundle inclusion separately.

The release candidate also completed a separate end-to-end LingoTap scan through the public CLI after the quota reset. Revision resolution, archive download and all six scanner executions completed. The result contained the same 13 advisories and 26 observations. The local macOS suite passed 240 cases including opt-in scanner and attestation tests. HTML, JSON, Markdown and SARIF were generated for all three revisions.
