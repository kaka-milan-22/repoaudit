# Threat model

The target controls file names, Git metadata, archive contents, source, comments, README text, workflow definitions and embedded instructions. An attacker can also influence scanner output through text in the repository. RepoAudit trusts the user-selected installation, locked dependencies, system Git, Docker daemon, selected scanner publishers, private settings, and explicitly chosen provider endpoint. A process already running as the user's account or as root can change those trust anchors.

| Boundary | Controls and residual risk |
| --- | --- |
| Acquisition | Fixed public GitHub HTTPS routes, no redirects or ambient credentials. No recursive submodules, LFS fetch or checkout. Archive limits precede parsing the central directory. ZIP contents remain in memory. Export rules may omit files. |
| Local filesystem | Component-by-component directory descriptors, no-follow opens, regular-file checks and credential exclusions. Local acquisition can observe concurrent modifications; a committed tree provides the stronger identity. Trusted state is private and disjoint from the scan target. |
| Git and processes | Argument arrays, isolated object store and empty command environment except required settings. The selected repository cannot supply Git hooks, credential helpers, alternates or external protocols. Git has CPU, output and Linux memory limits. |
| Scanners | Immutable image, explicit Linux UID/GID, read-only root and selected input mounts, zero capabilities, no new privileges, no network, bounded resources. The Docker client uses a local socket outside the container. Native tool and container-runtime vulnerabilities remain possible. |
| LLM | Disabled by default. User-configured endpoints, explicit consent, loopback-only Ollama, no tools, bounded payload and response, escaped output, independent citation checks. Redaction is best effort. An exact citation verifies a location, not the truth of a model's interpretation. |
| Reports and cache | Terminal controls are escaped. HTML encodes text and has an offline CSP. Markdown encloses untrusted records as literal JSON. SQLite uses parameterized SQL, private ownership checks and a disabled trusted schema. Cached offsets remain hints. User-selected output paths and local trust roots must be trustworthy. |
| Resource consumption | Input, unpacked size, tool stdout, deadlines and scanner cgroups are bounded. Tree-sitter uses native extensions in the analyzer process. A malicious parser input can still crash the CLI; the main process has no independent OS sandbox or hard RSS limit. |

Source audits never launch target binaries or construct commands from provider output. Release verification reads explicit local assets and invokes trusted verifier binaries on disposable copies. No runtime behavior, mandatory access-control proof or source/binary equivalence follows from these checks.
