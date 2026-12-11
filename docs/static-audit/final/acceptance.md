# PR 1 final security acceptance

Baseline `ef8d169a963614ef677cef36735ef08a5d320725`. Tested implementation and integration tests `6ef4b357d54a2ca9079d2937cb015840faed95e5`. The fully provisioned baseline passed 446 tests. The candidate passed 466 with native CodeQL, six official scanner images and the real attestation matrix enabled. Ruff lint and format, strict mypy, uv audit of 37 packages and wheel/sdist build completed. The wheel includes the sandbox profile. [Full regression result](regression.log)

## Detection results

| Frozen corpus | TP / FP / TN / FN before | After | Precision before → after | Recall before → after | F1 before → after |
| --- | --- | --- | --- | --- | --- |
| Credential flows | 8 / 0 / 4 / 1 | 9 / 0 / 4 / 0 | 1 → 1 | .889 → 1 | .941 → 1 |
| Original deep holdout | 6 / 0 / 4 / 1 | 7 / 0 / 4 / 0 | 1 → 1 | .857 → 1 | .923 → 1 |
| Deep development | 30 / 0 / 45 / 0 | same | 1 | 1 | 1 |
| Boundary development | 10 / 0 / 12 / 0 | same | 1 | 1 | 1 |
| Frozen browser | 12 / 0 / 16 / 0 | same | 1 | 1 | 1 |
| Former upstream holdout, now development | 0 / 0 / 4 / 8 | same | undefined | 0 | 0 |
| Independent upstream annotations | 1 / 0 / 10 / 1 | same | 1 | .5 | .667 |

The two recovered cases are conditional command dispatch and conditional logging of an environment-derived prefix. Neither implies execution or transfer. The evaluator still awards zero positive credit to inferred paths. Remaining FNs, previously unresolved labels, corpus hashes and language/category counts are in [the comparison](benchmarks.json).

Two newly pinned, independently authored npm manifests exercise a positive install declaration (esbuild) and a negative control (npm/run-script). Esbuild selects install.js; that file is absent from the manifest-only input, and the resolver reports FILE_ABSENT. The npm/run-script manifest has no install entry. Both observations matched. The tests check Git blob identity before parsing. Neither manifest is a labeled malicious repository. [esbuild input](https://api.github.com/repos/evanw/esbuild/git/blobs/7e54c6fc979b490baba9937b3893d1390473dde2) · [npm/run-script input](https://api.github.com/repos/npm/run-script/git/blobs/7cfaaec81966a980b1594a2cddbf62f5dc34fbc4)

## Native tools and database

The official macOS CodeQL 2.27.6 bundle tar.zst was downloaded, matched to GitHub's published SHA-256 `7240fa82b9ec43d0dc6d00a59f457e639b891f7ec5bc11409d77cf6506a6255f`, and installed in an isolated directory. The normal RepoAudit CLI performed build-mode none database creation, query execution with javascript-queries 2.5.2, and SARIF import. A pinned GitHub CWE-327 fixture yielded four imported alerts at lines 11, 17, 19 and 22. Another native run completed with empty results. The two integration cases check adapter behavior. The four imports include two rule IDs and do not establish an independent repository detection rate. Both receipts include stage exit codes, tool version, digest of the actual SARIF and import counters. [Official bundle](https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.6) · [Positive receipt](codeql-positive.json) · [Empty receipt](codeql-empty.json)

Trivy used schema 2 from ghcr.io/aquasecurity/trivy-db. The manifest bytes matched the registry digest, the compressed layer matched the manifest descriptor, and the installed trivy.db SHA-256 matched the database inside that layer. Version, UpdatedAt and NextUpdate were cross-checked against upstream metadata. At verification, 2026-12-11 09:19 UTC, the snapshot was inside its stated refresh window from 2026-12-11 07:12 through 2026-12-12 07:12 UTC. This check covers Trivy; OSV freshness remains unknown. [Digest and timestamps](trivy-db.json) · [Official database distribution](https://trivy.dev/docs/latest/configuration/db/)

## Scanner boundaries and self-scan

Runtime inspection captured all six containers. They had UID/GID 65532, working directory /tmp, network none, read-only roots, ALL capabilities dropped and no-new-privileges. The inspected bind mounts were read-only source/policy projections and dedicated DB directories. An injected harmless parent environment canary was absent. Regression tests check subprocess environment and cwd, target executable rejection, local Git and ZIP acquisition, host file access denial and denial of loopback TCP in the macOS native sandbox. The TCP test also checks a successful connection before applying the sandbox. The trusted CodeQL extractor runs its bundled extractor script against projected JS/TS files. The suite never executed the supplied repositories’ scripts. [Container receipts](container-inspection.json)

The offline deep self-scan returned strict exit 2, INCOMPLETE, with legacy HIGH_RISK. The repository's only tracked JavaScript input contained three comment lines. Native database creation returned 32, NO_SOURCE_EXTRACTED. There was no query result for that self-scan. Eight tainted or ambiguous call sites remained unresolved. All six official adapters ran. The separate positive and empty CodeQL receipts document successful executions on other inputs. [Self-scan](self-scan.json)

Both HIGH findings retained their severity. In key_sample.py, line 5 reads a fabricated fixture path and line 6 sends the resulting value to collector.example.invalid. In sample.py, line 6 reads REPOAUDIT_SYNTHETIC_ONLY, line 7 encodes it, and line 8 supplies the result as the request body. Each module contains only a docstring and an undecorated, uncalled function definition. Both names occur only at their definitions in tracked Python source. Source, transformations and sink digests were checked against the committed blobs. These are genuine static paths within inert fixtures. The tests directory remains in scope. [Full finding and flow evidence](high-evidence.json)

## Merge and release assessment

The review covered the PR diff from d0d8796, including acquisition, process invocation, taint resolution, CI exit semantics, newly published evidence and the changes since ef8d169. Existing test inputs and the version stayed intact. Old JSON fields and default CLI exit behavior remain available. Native CodeQL now requires the platform sandbox; Linux operators need bubblewrap and usable user namespaces, or can import separately produced SARIF. The additions are source-only analysis, test data, verified tool pin and acceptance documentation.

**Merge recommendation.** Merge the static scanner improvements after CI passes. No new HIGH or CRITICAL finding was observed in the implementation. A PASS on this repository is not an acceptance criterion.

**Release gates.** A failure to isolate a native child, a regression on frozen inputs, or reporting failed extraction as a clean scan blocks release. End-to-end native CodeQL was validated on macOS arm64. An equivalent Linux native CodeQL support claim still requires an actual Linux bundle and sandbox run. The ordinary Linux CI regression job alone does not satisfy that gate.

**Accepted static limitations.** Branch exploration is bounded to four levels when lowering, sixteen arm visits per invocation, and a bounded guard trace. General predicates, loops, exceptions and arbitrary callback behavior can remain unresolved. A lifecycle file association does not prove a function inside it runs. Dynamic shell commands, generated installers and package manager differences remain gaps. SSH signatures, public identities, Keychain password output and browser-store records have different semantics; access or network use alone does not establish theft. Native C Keychain out-parameters, arbitrary SQL, asynchronous callback-style store APIs, external destination ownership and runtime authorization remain outside verified coverage.

## Reproduction

Run from a trusted checkout with prepared official images and attestation fixtures as described in the [earlier audit](../report.md). To refresh the database to the recorded pin, run `uv run --frozen tools/prepare_scanners.py --trivy`. Preparation downloads outside the target scan; the scan itself stays offline. Retain the old database to reproduce the baseline. Fetch upstream fixtures as bytes.

```sh
asset_dir=$(mktemp -d)
mkdir "$asset_dir/fixture" "$asset_dir/bundle"
gh release download codeql-bundle-v2.27.6 -R github/codeql-action --pattern codeql-bundle-osx64.tar.zst --dir "$asset_dir"
(cd "$asset_dir" && echo '7240fa82b9ec43d0dc6d00a59f457e639b891f7ec5bc11409d77cf6506a6255f  codeql-bundle-osx64.tar.zst' | shasum -a 256 -c -)
tar -xf "$asset_dir/codeql-bundle-osx64.tar.zst" -C "$asset_dir/bundle"
export PATH="$asset_dir/bundle/codeql:$PATH"
gh api -H 'Accept: application/vnd.github.raw+json' repos/github/codeql/git/blobs/9916c811b7936b074250cf5f56eb8f8bf89add97 > "$asset_dir/fixture/tst.js"
export REPOAUDIT_CODEQL_FIXTURES="$asset_dir/fixture"
export REPOAUDIT_INTEGRATION_STATE="$HOME/.repoaudit"
# Set REPOAUDIT_ATTESTATION_FIXTURES to the prepared wheel, bundle and roots directory.
uv run --frozen pytest -q -ra
uv run --frozen repoaudit scan "$asset_dir/fixture" --codeql --offline --no-ai --level deep --format json
uv run --frozen repoaudit scan /absolute/path/to/primary/git/checkout --ref 6ef4b357d54a2ca9079d2937cb015840faed95e5 --codeql --offline --no-ai --level deep --official-scanners --strict-exit --format json
```

Use the seven detection benchmark commands and pinned upstream inputs in the [original reproduction section](../report.md). Compare the same inputs at ef8d169 and the tested implementation. The separate optional AI model evaluation was outside this static acceptance.
