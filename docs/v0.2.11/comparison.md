# v0.2.11 · AnB v5.0.0 local comparison

For the subsequent user-run scan with official scanners and a live model, see [observed results and proposed improvements](follow-up.md). The preview figures below describe the original local comparison.

The [public source archive](https://github.com/kaka-milan-22/AnB/tree/2327133a79893505b28db882ae372524f556aed8) was extracted into a fresh directory without Git metadata. Both versions reviewed the same synthetic text revision `cfb33d751f8c4a96bf34196e638d2fb5e5a52318`. No target code ran. Times below are single wall-clock observations on this Mac with JSON output outside the snapshot. Cache state and system load can affect them.

| Deep scan | v0.2.10 | v0.2.11 |
| --- | ---: | ---: |
| `--no-ai` | 0.583 s | 0.573 s |
| `--preview-ai` | 0.547 s | 0.563 s |
| `--preview-ai --independent` | unsupported, exit 2 | 0.786 s |
| Inventory | 199/200 | 199/200 |
| Static Rules, raw | 153/199 (76.9%) | 166/199 (83.4%) |
| Parser / function entries visited | 130/130 · 832/832 | 130/130 · 832/832 |
| INFO / finding candidates | 2 / 2 | 2 / 2 |
| Overall | INCOMPLETE | INCOMPLETE |

Applicable coverage is 166/167 (99.4%). The unsupported text file stays in both denominators. The binary `docs/anb-demo.gif` stays in Inventory, separate from the 46 text omissions. There were 11 unresolved tainted or ambiguous call sites, 2,380 unsupported construct observations and no IR budget events. Entry visits do not establish complete paths.

## Evidence and usage

Both RA-PERSIST candidates remain. v0.2.10 included adjacent lines and generic README prose. Both shell names collapsed to the same label. v0.2.11 uses distinct masked file labels and role hints. For `scripts/dotfiles-backup.sh:26`, lines 25, 41 and 67–68 show the list boundary, iteration and existence check. For `scripts/security-backup-test.sh:15`, lines 6–8 and 16–18 connect mktemp, cleanup, HOME rebinding and the later backup invocation. The startup write is labeled without exposing the value.

| Cold preview for gpt-6.2-sol | Initial requests | Input estimate | Max output | Estimated total | Admission reservation |
| --- | ---: | ---: | ---: | ---: | ---: |
| v0.2.10 finding packets, reconstructed | 2 | 2,419 | 3,400 | 5,819 | 13,201 |
| v0.2.11 finding packets | 2 | 2,800 | 3,400 | 6,200 | 14,722 |
| v0.2.11 combined | 8 | 9,463 | 13,600 | 23,063 | 51,945 |

Input estimates use serialized request bytes divided by four, rounded up per request. The old estimate uses its saved packets, system prompt and equivalent Responses schema. Reservations use bytes plus 64 and a 1,700-token output allowance per attempt. The configured limits were 120,000 admission tokens, eight requests and zero transport retries. Both finding packets could expand once in finding-only mode (four requests and an estimated 13,284 tokens combined). The combined cold run fills all eight slots before expansion. Prices and USD cap were unavailable. These are local projections, separate from the user-reported v0.2.10 run of 3,368 actual tokens and two inconclusive classifications. No new provider requests or measured accuracy claims.

Independent preview selected six of 105 eligible source files. The other 99 were outside the sample. All 105 remain unanalyzed by a model in preview. The ten source files include the two shell scripts, six anchors below and supporting declarations from `cmd/alice/main.go` and `internal/redact/redact_test.go`. SECURITY.md contributes local topic references and normalized hints only.

| Property | Anchor |
| --- | --- |
| Secret Handling | `cmd/alice/backfill.go:37` |
| Authentication | `internal/access/service.go:144` |
| Sensitive Data Protection | `cmd/alice/safe.go:38` |
| Authorization | `internal/access/approval.go:133` |
| Logging and Redaction | `internal/redact/redact.go:82` |
| TLS Configuration | `scripts/v4backup/main.go:150` |

## Isolated adapters

No host scanner was discovered on PATH. All six default adapters lacked image configuration. All six official digest pins and both offline databases were present. A separate standard `--no-ai --official-scanners` run took 6.476 s. Gitleaks returned FINDINGS with two INFO matches classified as SYNTHETIC_TEST_SECRET. Semgrep, OSV Scanner, Syft, Trivy and Scorecard returned PASS within their configured scopes. The Trivy database was overdue (NextUpdate 2026-12-12 15:12 UTC+8). The dependency assessment remained DATABASE_UPDATE_OVERDUE and the scan INCOMPLETE. No installation, pull or database update occurred. See [scanner limitations](../scanner-integration.md).

## The 46 text omissions

The old gate accepted a fixed extension list or a shebang. The following paths all failed that gate. The new generic rule pass adds 13 files. Another 32 are outside source rule scope. One plain-text input remains unsupported. No text file failed or exhausted the scan budget.

### ANALYZED · build, shell or dependency input (3)

    deploy/Dockerfile
    go.mod
    go.sum

### ANALYZED · source template (1)

    scripts/signer-acceptance/fixture.go.in

### ANALYZED · supported extension (9)

    docs/Architecture.html
    internal/hardware/bridge_darwin.m
    internal/hardware/swift/Approval.swift
    internal/hardware/swift/Enclave.swift
    internal/hardware/swift/LocalStorage.swift
    internal/hardware/swift/Storage.swift
    scripts/approval-preview/main.swift
    scripts/local-acl-check/main.swift
    scripts/signer-acceptance/keychain.swift

### NOT_APPLICABLE · documentation or repository metadata (31)

    .gitignore
    CHANGELOG.md
    LICENSE
    README.md
    SECURITY.md
    docs/superpowers/plans/2026-05-28-alice-exec.md
    docs/superpowers/plans/2026-05-28-enrollment-pairing.md
    docs/superpowers/plans/2026-05-29-exec-allowlist-confirm.md
    docs/superpowers/plans/2026-05-29-exec-allowlist.md
    docs/superpowers/plans/2026-05-30-allowlist-lint.md
    docs/superpowers/plans/2026-05-30-allowlist-rules-regex.md
    docs/superpowers/specs/2026-05-28-alice-exec-design.md
    docs/superpowers/specs/2026-05-29-alice-exec-allowlist-design.md
    docs/superpowers/specs/2026-05-30-allowlist-lint-design.md
    docs/superpowers/specs/2026-05-30-allowlist-rules-regex-design.md
    docs/v4/ADR-001.md
    docs/v4/ADR-002-approval-ux.md
    docs/v4/acceptance.md
    docs/v4/agents.md
    docs/v4/approval-acceptance.md
    docs/v4/backup.md
    docs/v4/bob-logging.md
    docs/v4/configuration.md
    docs/v4/cryptokit.md
    docs/v4/docker.md
    docs/v4/operations.md
    docs/v4/release.md
    docs/v4/signer-acceptance.md
    docs/v4/signer.md
    docs/v4/terminal-reveal.md
    skills/anb-secrets/SKILL.md

### NOT_APPLICABLE · empty or comment-only text (1)

    scripts/trusted-images.txt

### UNSUPPORTED · unrecognized file type (1)

    internal/pwgen/wordlist.txt
