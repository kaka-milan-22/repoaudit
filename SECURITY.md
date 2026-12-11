# Security policy

Use a trusted RepoAudit installation and pass an untrusted project as an input path or a public GitHub URL. Keep the configuration directory private and outside the target. Keep source builds, dependency installation, database preparation and release verification separate from repository scanning.

Report a security concern privately to the project's maintainer before publishing details. Include the affected version, platform, boundary involved, and sanitized evidence. Use synthetic data in regression cases. Omit access tokens, real credential files and private source.

The trust assumptions, residual risks and dated review of v0.2 are documented in the [threat model](docs/threat-model.md) and [self review](docs/v0.2/self-audit.md).

Release hardening reviews the trust boundary between source evidence, model citations and final decisions. Run the integration suite with a disposable source projection. Keep model credentials outside Git and use only specifically authorized endpoints. A source-only report leaves artifact provenance, runtime dispatch and authorization gaps explicit. The third-round evidence and remaining limitations are in docs/hardening.

### Scanner and CodeQL limits

Container timeouts can remove an entire scanner's evidence from a partial report. Check the recorded timeout, outcome, exit code and cleanup receipt. The sandbox projects reviewed JS/TS text without package manifests or build commands. Linux binds only the selected staged Node executable's private directory read-only and clears the host process environment. The distribution's system files and trusted CodeQL bundle remain readable inside the namespace. This boundary relies on a working kernel, bubblewrap, the trusted extractor and a trusted host executable search path. Native extractor bugs and incomplete parsing remain residual risks. [Acceptance measurements](docs/v0.2.10/benchmark.md)
