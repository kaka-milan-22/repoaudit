# v0.2.6 static detection validation

## Datasets and decisions

The detection freeze is `005eeea8be964f1cb67ffb6132df1a617ee98e15`. The [evaluation protocol](evaluation-protocol.md) pins the upstream revision, two new files, unit of analysis, matching policy and metrics. A subsequent Ruff import-spacing correction produced an identical Python AST. No detector was tuned on the new labels. Both external sets come from the same upstream project. Several old examples are near-duplicates. These measurements have limited generalizability.

| Dataset | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Original held-out, historical | 0 | 0 | 4 | 8 | undefined | 0 | 0 |
| Same upstream labels, now development, frozen engine | 0 | 0 | 4 | 8 | undefined | 0 | 0 |
| Call-binding development tests | 6 | 0 | 6 | 0 | 1 | 1 | 1 |
| Original synthetic development suite | 10 | 0 | 12 | 0 | 1 | 1 | 1 |
| New independent DOM JS and React TSX | 0 | 0 | 10 | 2 | undefined | 0 | 0 |

For both external corpora the strict primary-line and manually reviewed same-operation scores are identical. The entire files had zero matching security findings, including off-label lines. INFO capabilities were reviewed separately. The synthetic and call-binding suites use per-example outcomes. Full external outcomes, including negatives, are in the [original record](heldout.json), [development rerun](external-development-retest.json) and [independent record](independent.json). The two Python cases retain their positive labels.

## Original misses reviewed individually

The three original files parse without a Tree-sitter error. There was no observed sanitizer blocking a trace. No result can be recovered by shifting a citation. The JavaScript corpus exercises a sink-oriented third-party rule. Each positive function has a parameter but no observed caller or other evidence of attacker control. Initially the analyzer discarded call arguments at function entry. The frozen implementation propagates arguments for supported observed calls. The original examples still lack that binding.

| Original upstream positive | Observed operation | Original and final result |
|---|---|---|
| insecure-document-method.js:5 | Parameter concatenated into innerHTML | Capability at 5. Caller trust unresolved. |
| insecure-document-method.js:10 | Parameter assigned to outerHTML | Capability at 10. Caller trust unresolved. |
| insecure-document-method.js:16 | Parameter concatenated at 14, local variable passed to document.write at 16 | Capability at 16. Local alias does not establish origin. |
| insecure-innerhtml.js:5 | Parameter concatenated into innerHTML | Capability at 5. Caller trust unresolved. |
| insecure-innerhtml.js:10 | Parameter assigned to body.innerHTML | Capability at 10. Caller trust unresolved. |
| insecure-innerhtml.js:16 | Concatenation at 14 assigned through a local name | Capability at 16. Caller trust unresolved. |
| mktemp.py:4 | Positive label on unreserved name request, default directory | No Finding. Only the name tf is bound by the import. No consuming file operation. |
| mktemp.py:6 | Positive label on unreserved name request with explicit directory | No Finding. Same unbound module identifier, no consuming file operation. |

For Python, execution of the isolated source would encounter an unbound name at line 4 before line 6. No Python fixture was executed. Both calls require a valid binding to generate a name. A filesystem race would additionally require later nonexclusive creation/use in a shared directory and an actor able to influence that path. There is no such operation in either example. The detector models unsafe use of a shared path. Standalone name generation is outside its finding threshold.

An intermediate parameter-as-conditional-finding experiment matched six JavaScript labels (6 TP, 0 FP, 4 TN, 2 FN). It also reported parameters with no demonstrated caller. That approach was discarded before the independent freeze. Its score is excluded from all final results.

## New independent misses

| Upstream positive | Strict | Semantic | Evidence and boundary |
|---|---|---|---|
| dom-based-xss.js:2 | FN | FN | document.write is recognized at line 2, but document.location.href and its substring operation are outside the modeled source/transform chain. Only a capability was emitted. |
| react-dangerouslysetinnerhtml.tsx:11 | FN | FN | The component reads a prop, places it in an HTML-bearing object and passes that object to React.createElement on line 12. The detector does not model this framework sink or establish prop provenance. No security finding on either line. |

The other ten upstream cases yielded no finding. Some TSX negatives exercise the same unsupported API. Passing those labels is not evidence of correct sanitizer analysis. Reproduce using the two blob IDs in [independent-inputs.json](independent-inputs.json) and `uv run tools/detection_benchmark.py --independent DIRECTORY`. For the original corpus use `--heldout DIRECTORY`.

## Supported propagation and limits

Call-specific traces connect a known source, argument, formal parameter, local aliases, supported returns and the HTML sink. Tests cover declarations, arrows, anonymous functions, literal-object destructuring with rename, a browser message data callback, and a nested call returning the input. Separate negatives cover constant or unknown input, unrelated object fields, event metadata, a sanitizer call and a text-only sink. Unknown calls and unbound parameters carry no affirmative external provenance. An opaque sanitizer call can interrupt a path without independently proving the sanitizer safe.

The resolver supports unambiguous top-level declarations and function-valued variables, simple immediate function expressions and a narrowly recognized browser callback. Dynamic dispatch, arbitrary callbacks, cross-file argument resolution, general destructuring, lexical closures and path feasibility remain incomplete. Depth, call and visit limits bound work. Evidence is static and partial.

## Real revisions and independent projects

| Engine | kind-reminder revision | Three issue families found | All findings | Advisory identities | LaunchAgent |
|---|---|---:|---:|---:|---|
| 0.2.5 | cdd9f7d | 0/3 | 8 | 5 | INFO |
| 0.2.5 | 430b39c | 0/3 | 3 | 0 | INFO |
| 0.2.6 | cdd9f7d | 3/3 | 16 | 5 | INFO |
| 0.2.6 | 430b39c | 0/3 | 3 | 0 | INFO |

The real paired dataset has three positives and three repaired negatives. For those issue families the new engine has 3 TP, 3 TN, 0 FP, 0 FN. Each family counts once. Scanner advisories and multiple observations of one issue are excluded from these six labels.

Dashboard data reaches inline handlers at lines 240 and 242. The escaping helper addresses HTML characters and leaves the JavaScript string context exposed. The repaired implementation uses a text sink and event listeners. In telegram.go the token contributes to the URL at line 54, the HTTP operation is at 61 and its error is returned at 63. A transport error may carry the URL. The automated path stops at the error return. Downstream error wrapping and recording require manual review. The fix substitutes bounded error categories. In restore.sh:56–58 a timestamp-derived shared path is reused and receives restored content. The repair creates a private random output directory. No browser execution, network-error reproduction or filesystem attack was performed.

The four scans used matching scanner digests and Trivy/OSV database metadata. Source snapshots were independently bound to their GitHub SHA and passed through RepoAudit archive validation after anonymous revision resolution hit its rate limit. Optional repository metadata was not refreshed. All six scanner checks on these four snapshots completed. Static AI usage was zero. See [matrix](matrix.json), [0.2.5 before](v025-before.json), [0.2.5 after](v025-after.json), [0.2.6 before](v026-before.json) and [0.2.6 after](v026-after.json). The evidence extracts preserve source digests, scanner outcomes and raw report hashes.

The three new rule families produced no findings on the pinned [AnB](anb.json) and [LingoTap](lingotap.json) scans. LingoTap Scorecard execution completed with skipped check coverage. The [offline self-audit](self.json) on the frozen source reported HIGH_RISK including checked-in synthetic fixtures. These repository scans lack comprehensive ground truth for FP or FN rates.

Local validation on macOS arm64 exercised the real scanner and attestation integrations. Locked sync, 307 tests, Ruff check/format, mypy, dependency audit (37 packages), wheel and sdist build passed. Experimental AI discovery remains a [protocol](discovery-evaluation.md). Cost estimates require complete provider usage and applicable sourced, dated pricing. No paid request was used.
