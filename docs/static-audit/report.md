# Static scanner audit

Baseline was upstream main at `d0d879688cf9ba3a5f2c852cf7e19e343d3bd521`, package 0.2.8. The locally installed checkout was at acf73ef with three untracked files. Evaluation used separate worktrees. The tested implementation is `f4855e736c4e867000f2106cc06b3d5344fe76b2`.

## Confirmed defects and changes

| Area | Baseline behavior | Implementation |
| --- | --- | --- |
| Sources | AST and IR recognized different credential path families. Generic SSH-directory matching also covered public material. | `sensitive_paths.py`, `flow.py` and `taint.py` share literal operand classification. Modeled reads can produce an unresolved source without a sink. |
| Resolution | Module-qualified Python calls, selected named Node imports, cross-package Go calls and callbacks crossing module boundaries lost their target. | `language_ir.py` and `taint.py` preserve defining function identity, resolve selected imports and index unconditional local Go exports. Compression, DNS, process arguments and bounded literal transforms retain additional evidence. |
| Evidence | Python AST and IR could report the same verified HTTP path. AST findings omitted source evidence. | IR seeds its deduplication set with verified Python HTTP paths. Findings include supporting source evidence. The engine still distinguishes inferred paths. |
| Shell | The rule inventory could identify a network capability without linking its literal upload operand. | `shell_flow.py` and `analysis.py` recognize a restricted one-command curl upload with a classified file operand. |
| Acquisition and tooling | ZIP reads delegated decompression to every codec accepted by zipfile. Tool lookup could select a local executable under the scanned directory. | `acquisition.py`, `scanners.py` and `codeql_runner.py` bound the ZIP read, restrict codecs, reject ambiguous names and validate the resolved scanner path. CodeQL children use the system tool search path. |
| Scanner results | Empty objects could masquerade as empty result arrays. A nonempty string in a generic SARIF invocation flag passed a truthiness test. | Generic adapters validate these shapes and require boolean true for reported SARIF invocations. Dedicated CodeQL import retains its existing failure semantics. |
| Decision | A clean dependency check could produce a broad negative vulnerability assessment under partial coverage. Trivy refresh deadlines were discarded. | `assessment.py`, `models.py` and `cli.py` expose overdue snapshots, restrict negative conclusions, and add coverage-first `scan_outcome` and optional `--strict-exit`. Legacy `status` and default process exit behavior remain available. |

## Detection benchmark

Each tuple gives TP / FP / TN / FN. The first three rows score verified static paths. The remaining rows score the evaluator's specific rule or annotated source line. Different units and corpora should be compared within a row.

| Corpus | Baseline | Candidate | Precision before → after | Recall before → after | F1 before → after |
| --- | --- | --- | --- | --- | --- |
| Separate credential corpus | 4 / 0 / 4 / 5 | 8 / 0 / 4 / 1 | 1 → 1 | .444 → .889 | .615 → .941 |
| Original deep development | 30 / 0 / 45 / 0 | 30 / 0 / 45 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |
| Original deep holdout | 6 / 0 / 4 / 1 | 6 / 0 / 4 / 1 | 1 → 1 | .857 → .857 | .923 → .923 |
| Boundary development | 10 / 0 / 12 / 0 | 10 / 0 / 12 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |
| Frozen browser cases | 12 / 0 / 16 / 0 | 12 / 0 / 16 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |
| Upstream former holdout, now development | 0 / 0 / 4 / 8 | 0 / 0 / 4 / 8 | undefined | 0 → 0 | 0 → 0 |
| Upstream independent | 1 / 0 / 10 / 1 | 1 / 0 / 10 / 1 | 1 → 1 | .5 → .5 | .667 → .667 |

The new 13-case corpus was written and baseline-scored before implementation. Its SHA-256 is `09a2a4de2f06b579b3391771164f70c9bb6ab4887e4b7f2484c8ae8e257cc103`. It uses inert source strings, fabricated paths, fixture environment names and reserved domains. The same author produced the cases and implementation. Several inputs share a file-read pattern, so the four additional detections are evidence for these cases only. The installation case scores a flow in the script selected by the manifest. The scorer does not establish lifecycle reachability. Auxiliary expectations and previously unresolved cases are preserved. A corpus with no positives for a language cannot estimate its recall.

Per-case outcomes and TP/FP/TN/FN by language and attack category are in [credential baseline](credentials-before.json), [credential candidate](credentials-after.json), [original development](development-after.json) and [original holdout](independent-after.json). The external corpus does not show an improvement. The per-rule records and annotations are in the adjacent upstream JSON files.

## Verification

The fully provisioned suite passed 427 baseline and 446 candidate tests on macOS arm64 with Python 3.13.11. All six pinned adapters ran through OrbStack, and the ten real attestation cases used the pinned GitHub CLI demo bytes and trusted roots. The initial default run had 416 passed and 11 skipped. The focused CodeQL runner and SARIF import suite passed 43 tests using controlled execution receipts; a native CodeQL CLI was unavailable on PATH. Ruff lint, format and strict mypy passed. The project built from the trusted checkout and uv audit reported zero known issues in 37 packages. [Baseline execution](baseline-full-tests.log) · [Candidate execution](candidate-full-tests.log) · [CodeQL receipt tests](codeql-tests.log)

An offline deep scan of the implementation commit with AI disabled and six official adapters returned legacy HIGH_RISK and strict INCOMPLETE (exit 2). Both HIGH findings are pre-existing inert fixtures. The scan recorded zero CRITICAL findings. Four MEDIUM dependency matches refer to the scanner fixture requirements. Trivy's database refresh was overdue. The engine recorded 964 unsupported construct observations and eight unresolved tainted or ambiguous calls. Gitleaks, Trivy and OSV returned findings; Semgrep, Syft and Scorecard completed with PASS. The reports retain all individual finding locations and scanner receipts in [baseline](self-scan-baseline-summary.json) and [candidate](self-scan-summary.json).

Boundary tests exercise archive traversal, metadata budgets, symlinks, local Git committed trees, timeout, invalid scanner output, AI authorization and prompt injection. A new CLI sentinel test supplies Python startup, setup, test configuration, build-backend and npm install entry points and checks that no marker was created. Separate tests cover scanner binary containment and rejection of non-deflate compressed members. The trusted adapters and native parsers remain inside the trusted computing base. These checks exercise selected entry paths and failure modes.

## Remaining work

**P1** Model conditional execution and control-flow joins, preserving guard evidence. The conditional dispatch case and the original conditional logging case remain FN. Browser callback and framework resolution also miss upstream samples. Installation trigger resolution, dynamic imports, downloaded-code execution, indirect persistence and runtime authorization remain incomplete.

**P1** Improve source-specific provenance for SSH agent protocol operations, native Keychain calls, browser databases, wallet seed phrases and application-specific stores. Environment access supplies coarse evidence for provider keys. Lexical indicators and file paths alone cannot determine the data returned. Model more shell forms, multipart payloads, build constraints, and interprocedural side effects. Go module replacements, arbitrary callbacks and reflective dispatch remain unresolved.

**P2** Quantify accuracy with independently authored whole-repository samples and multiple relevant paths per repository. The current scorer awards one positive per case. OSV database freshness and target dependency completeness remain unknown. An overdue database can still identify historical matches. Current coverage does not support a claim about the absence of new vulnerabilities.

## Reproduction

Run these commands only in a trusted RepoAudit checkout. The fixture corpus is consumed as text.

```sh
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen mypy src
uv run --frozen pytest -q -ra
uv run --frozen pytest -q tests/unit/test_codeql_execution.py tests/unit/test_codeql_sarif.py

git worktree add --detach /tmp/repoaudit-baseline d0d879688cf9ba3a5f2c852cf7e19e343d3bd521
for split in development independent credentials; do
  uv run --project /tmp/repoaudit-baseline --frozen tools/benchmark.py "$split"
  uv run --frozen tools/benchmark.py "$split"
done
uv run --frozen tools/detection_benchmark.py
uv run --frozen tools/browser_boundary_validation.py
uv audit --locked
uv build
```

For both external boundary splits, download blobs as data. The scorer independently checks their Git blob IDs.

```sh
fixture_dir=$(mktemp -d)
for manifest in docs/v0.2.6/heldout-inputs.json docs/v0.2.6/independent-inputs.json; do
  jq -r '.[] | [.sha, (.path | split("/") | last)] | @tsv' "$manifest" |
  while read -r blob name; do
    gh api -H 'Accept: application/vnd.github.raw+json' "repos/semgrep/semgrep-rules/git/blobs/$blob" > "$fixture_dir/$name"
  done
done
for split in heldout independent; do
  uv run --project /tmp/repoaudit-baseline --frozen tools/detection_benchmark.py "--$split" "$fixture_dir"
  uv run --frozen tools/detection_benchmark.py "--$split" "$fixture_dir"
done
```

The full integration run requires the locally prepared official images, the pinned Trivy DB, the OSV snapshot and the attestation inputs. Database generation and tool versions are recorded in the self-scan receipts. Obtain the wheel and bundle at CLI commit ba1007a6a81227d9f4b7980fa89f5978ee1e9414 and save the separate `gh attestation trusted-root` output as roots.jsonl alongside them. The wheel is never installed. [Scanner preparation](../scanner-integration.md) · [Attestation materials](../v0.2/release-verification.md)

```sh
REPOAUDIT_INTEGRATION_STATE="$HOME/.repoaudit" REPOAUDIT_ATTESTATION_FIXTURES="$fixture_dir/attest" uv run --frozen pytest -q -ra
uv run --frozen repoaudit scan /absolute/path/to/primary/git/checkout --ref f4855e736c4e867000f2106cc06b3d5344fe76b2 --level deep --offline --no-ai --official-scanners --strict-exit --format json --output /tmp/repoaudit-self.json
```

## Final acceptance on the same PR

The [follow-up report](final/acceptance.md) supersedes the conditional-flow, stale Trivy and missing native CodeQL observations above for the final implementation. Earlier results remain as baseline evidence.
