# Scanner preparation and execution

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
| Semgrep 1.189.0 | docker.io/semgrep/semgrep | Bundled Python eval rule and validated line |
| Gitleaks 8.30.1 | ghcr.io/gitleaks/gitleaks | Synthetic marker, redacted JSON |
| Syft 1.57.2 | docker.io/anchore/syft | Identified pinned package and version |
| Trivy 0.77.0 | ghcr.io/aquasecurity/trivy | Manifest matches against offline DB |
| OSV-Scanner 2.7.1 | ghcr.io/google/osv-scanner | Offline ecosystem archive lookup |
| Scorecard 5.7.0 | ghcr.io/ossf/scorecard | Local Pinned-Dependencies check |

The real regression uses a fixture with a Python manifest, an inert eval example and a workflow reference. It checks output contracts and cited locations. The default unit suite uses mocks for failure modes. Digest, platform, DB timestamps and actual Navop results are available in [scanner results](v0.2/scanner-results.json). Semgrep PASS applies to its configured rule only. Gitleaks can flag formatting strings or examples. Dependency observations establish a match against the reported package/version. Production reachability requires separate evidence.
