# RepoAudit v0.2.6

This release adds bounded static checks for JavaScript markup contexts, Go HTTP errors containing credentials, and nonexclusive creation under shared temporary paths. JavaScript call analysis propagates supported observed sources across arguments and returns. AI Semantic Review remains Experimental, off by default and advisory only. The release uses commit `66513fa740db2ef532e76f86fe5898b84d8e29e8`. Its bundled READMEs retain the previous release's installation link.

## Install

```sh
uv tool install https://github.com/kaka-milan-22/repoaudit/releases/download/v0.2.6/repoaudit-0.2.6-py3-none-any.whl
repoaudit --version
repoaudit scan ./project --offline --no-ai
```

## Detection evidence

On the paired kind-reminder revisions, v0.2.5 detected 0/3 known issues before repair. v0.2.6 detected 3/3 before repair and 0/3 after repair. The three families were dashboard inline JavaScript injection, a credential-bearing HTTP error return, and predictable restore output storage. Runtime exploitability and downstream propagation beyond the observed paths remain unverified.

| Dataset | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Paired real regressions | 3 | 0 | 3 | 0 | 100% | 100% | 100% |
| Synthetic development | 10 | 0 | 12 | 0 | 100% | 100% | 100% |
| JavaScript parameter development | 6 | 0 | 6 | 0 | 100% | 100% | 100% |
| Original external held-out (also rerun as development) | 0 | 0 | 4 | 8 | undefined | 0% | 0% |
| Frozen independent DOM JS / React TSX | 0 | 0 | 10 | 2 | undefined | 0% | 0% |

Strict line and manual semantic matching agreed on both external sets. These results do not establish improved general DOM XSS recall. The original eight false negatives were insecure-document-method.js lines 5, 10 and 16, insecure-innerhtml.js lines 5, 10 and 16, and mktemp.py lines 4 and 6. The JavaScript sinks had unresolved caller trust. The Python examples called an unbound module identifier and showed no consuming file operation. The independent false negatives were dom-based-xss.js line 2 (document.location and substring propagation) and react-dangerouslysetinnerhtml.tsx line 11 (React props and createElement). All upstream positive labels were retained. [Full validation and case records](https://github.com/kaka-milan-22/repoaudit/blob/66513fa740db2ef532e76f86fe5898b84d8e29e8/docs/v0.2.6/validation.md).

307 local tests passed. macOS and native Linux amd64 CI passed on the tagged commit. Release assets include a wheel, sdist, CycloneDX 1.5 production-dependency SBOM and SHA256SUMS. Checksums verify downloaded bytes. Static analysis cannot establish that arbitrary software is completely safe. [CI run](https://github.com/kaka-milan-22/repoaudit/actions/runs/48513592335).

## Next-version roadmap

Extend the Browser Source Model and String Transformation Propagation. Model React / TSX Framework Sinks, improve Cross-file Taint Analysis and Sanitizer Verification, and evaluate on a larger independent benchmark frozen before development.
