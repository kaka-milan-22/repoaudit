# v0.2.0 implementation and verification

The initial checkout had no Git commits. The following inventory records this increment. The original reports remain under docs/examples.

| Area | Files |
| --- | --- |
| Project and lock | pyproject.toml, uv.lock |
| Acquisition and private state | src/repoaudit/{acquisition,_git_reader,config,storage}.py |
| Analysis and orchestration | src/repoaudit/{language_ir,taint,flow,analysis,coverage,models,orchestrator,advisories}.py |
| Integration and output | src/repoaudit/{providers,scanners,integrity,reporting,cli}.py, src/repoaudit/scanner-lock.json |
| Tools | tools/prepare_scanners.py, tools/benchmark.py |
| Tests and inert examples | tests/unit/{test_boundaries,test_deep,test_release}.py, tests/integration/test_official_scanners.py, tests/fixtures/deep/corpus.json, tests/fixtures/scanners/{requirements.txt,math_sample.py,.github/workflows/fixture.yml} |
| Documentation | README.md, README_CN.md, SECURITY.md, docs/{architecture,threat-model,data-flow,scanner-integration,benchmark}.md |
| Results | docs/v0.2/{delivery,self-audit,navop-review,release-verification}.md, docs/v0.2/{scanner-results,original-clues,benchmark,navop}.json, docs/v0.2/navop.html |

macOS arm64 with OrbStack running the real linux/arm64 scanners: the opt-in full suite passed 133 tests. Linux/amd64 via emulation: 131 passed, two skipped (external gh and Docker integration). The six real scanner protocols were exercised against inert fixtures and the pinned Navop tree. Public provider API tests used mocked HTTP. No real provider received source.

Locked sync, Ruff checks and formatting, mypy, source and wheel build, CycloneDX SBOM export, doctor and both CLI fixture scans succeeded. uv audit reported no known vulnerabilities or adverse statuses in 37 RepoAudit packages at the time of the check. The suspicious fixture returned HIGH_RISK. The benign offline fixture returned INCOMPLETE, zero findings, with external adapters unconfigured in the default profile.

The executable host acceptance checks passed. Full production release validation remains open for Linux/amd64 real scanner parity, standalone Cosign positive verification, broader language-flow coverage and evaluation of LLM behavior beyond the mocked protocol. See the benchmark for labeled-case metrics and its single false negative. The parser cache is bounded and process-local. Cross-commit persistent AST reuse, runtime tracing and reproducible source-to-binary proof remain open. No package, release or Git changes were published.

The optional local Linux binary adapter was also exercised offline with the linux/arm64 Gitleaks ELF copied from its pinned official image. SHA256 db4d43dd4ab54f047a2d18d210a8d2294e2e5cc26d1e26a299a9675916f5647d matched before execution. The inert scanner fixture returned PASS for this additional run.
