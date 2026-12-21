# Static path benchmark

The unit is one labeled synthetic case. A positive requires an actual source-level value path in the case and a STATIC_PATH_VERIFIED result from the engine. A partial path receives no positive credit. The negative set includes ordinary SSH configuration, public HTTP, credential storage, unsupported dynamic calls and lexical security indicators. Several rule examples are deliberately comments; their secondary expectation is detection of a reference, without a verified transfer. The corpus is inert and never imported. Each case specifies its expected path, any required capability or partial result, and a forbidden runtime claim.

Run `uv run tools/benchmark.py` in the trusted checkout. The runner checks five languages with 15 cases each, including cross-file transfer, encoding, serialization, dynamic endpoints and prompt-like text. It measures process peak RSS via getrusage and elapsed time for the analysis loop. Model use is disabled. Ground truth is checked in separately from the engine.

| Cases | TP | FP | TN | FN | Precision | Recall | F1 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 75 | 29 | 0 | 45 | 1 | 1.000 | 0.967 | 0.983 |

The Python cross-file example was reported as partial. The labels are intentionally small and mostly straight-line; they are not representative estimates for production Rust or malicious repositories. One run took approximately 0.022 seconds and peaked at 43.5 MiB process RSS with zero LLM tokens. See timestamps and exact measurements in the [machine-readable result](v0.2/benchmark.json). Accuracy was calculated solely from this labeled corpus.

The hardening development set has 75 labeled cases. The separate holdout in tests/fixtures/deep/holdout.json has 12 new cases, including aliases, async wrappers, Rust trait implementations, encryption, logging, misleading comments and benign operations. Run tools/benchmark.py with development or independent. Both are synthetic tests of source-to-sink recognition. Neither estimates real-world malware prevalence or detection accuracy. Per-language and per-category results, time and peak RSS are in docs/hardening. Undefined class metrics are null. The semantic benchmark uses nine separately labeled snippets. The model receives a cited candidate, without the expected label. This tests review quality conditional on candidate selection.

The [static audit comparison](static-audit/report.md) includes the original boundary, browser and deep-flow sets, both pinned upstream splits and a separate credential transfer corpus. Each result file retains failing cases and the evaluator's scope.

[PR #1 final rerun](static-audit/final/benchmarks.json) preserves the original corpora, all remaining misses, and the separate results for development and independent inputs. External npm manifests test entry declarations. The GitHub CodeQL corpus tests the native adapter and SARIF import.

## v0.3.0

The [acceptance report](v0.3.0/acceptance.md) separates the offline end-to-end sample, IR corpus, Semgrep language pairs, challenging controls and pinned engineering regressions. [Rule positions](v0.3.0/rules.md) and [projected paths](v0.3.0/projection.md) use different counting units. The frozen browser and upstream corpora retain their original scoring rules. No fixture or target code is executed.
