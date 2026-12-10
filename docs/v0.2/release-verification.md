# Release verification

The positive end-to-end test used the public GitHub CLI test wheel and matching Sigstore bundle at CLI commit `ba1007a6a81227d9f4b7980fa89f5978ee1e9414`. The wheel was treated as bytes. The trusted roots for GitHub and the Sigstore public instance were downloaded separately with `gh attestation trusted-root`. The shipped parser rejects a mismatch in any of repository, workflow, source commit or subject digest.

```sh
uv run repoaudit verify-release github_provenance_demo-0.0.12-py3-none-any.whl \
  --sha256 ae57936def59bc4c75edd3a837d89bcefc6d3a5e31d55a6fa7a71624f92c3c3b \
  --bundle github_provenance_demo-0.0.12-py3-none-any-bundle.jsonl \
  --trust-root roots.jsonl \
  --signer https://github.com/actions/attest-demo/.github/workflows/build-python.yml@refs/heads/main \
  --issuer https://token.actions.githubusercontent.com \
  --repository actions/attest-demo --workflow .github/workflows/build-python.yml \
  --commit a6c23b9806c593664f68637c8f9d45dfcf98b2db
```

The CLI returned CHECKSUM_VERIFIED, SIGNATURE_VERIFIED, PROVENANCE_VERIFIED and NOT_VERIFIED for source/binary equivalence. With an invalid bundle the real gh verifier rejected the input. The standalone Cosign branch uses verify-blob with a local bundle, trusted root and exact issuer and identity; no real Cosign execution was performed on this host. The Navop source audit did not download or verify its release binaries. Supply the expected identity and source policy independently of an artifact under review. [Upstream test assets](https://github.com/cli/cli/tree/ba1007a6a81227d9f4b7980fa89f5978ee1e9414/pkg/cmd/attestation/test/data)
