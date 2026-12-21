# Scanner projection and file coverage

Every Docker adapter uses the same disposable projection of the accepted snapshot text. Acquisition exclusions and unvisited entries are still reported separately under `metadata.inventory_omissions` and `inventory_gap`. RepoAudit validates paths, withholds private paths, rejects conflicting files before launch, and writes each remaining file exclusively. The host repository is never mounted directly.

The projection keeps ordinary dotfiles, hidden source directories, scanner-prefixed source names and CI workflows, including scanner-named GitHub Actions workflows. It withholds scanner policy directories and configuration or ignore files at any depth. See [the explicit control names](../../src/repoaudit/projection.py). The adapters run in `/tmp` with a separate read-only policy mount. The official Semgrep pin requests skipped path details, disables its implicit test and vendor exclusions, and uses the verified local rules. Replacement binaries can have different filtering behavior. New versions require revalidating both control names and CLI flags. Additional matches and file receipts still count toward the 8 MiB adapter stdout cap. Overflow fails the adapter.

## Reading the JSON

`metadata.scanner_projection.files` lists the sorted paths eligible for the mount. `excluded` maps each withheld text path to its reason. These names appear once for all six adapters. Each entry under `metadata.scanner_coverage` records what happened to that input. The existing `metadata.scanner_attempts` and `checks` retain execution and cleanup details.

| Field | Interpretation |
| --- | --- |
| `input` | Reference to the shared manifest when a run was attempted. Null if no submission occurred. |
| `delivery` | CONFIRMED requires an adapter response accepted by the protocol, including the recognized OSV no-source response. An attempted command without a usable response leaves delivery UNKNOWN. Earlier failures and disabled checks report NOT_SENT. |
| `default_status`, `default_reason` | Use for every projected file with no explicit entry. A successful execution supplies no positive evidence for unlisted files. |
| `dispositions` | Groups of zero-based indices into `files` with a common status and sanitized reason. Shared exclusions are always EXCLUDED. |
| `counts` | Every accepted text input receives one status per adapter. ANALYZED requires a reported path or matched location. Other states include SKIPPED, EXCLUDED, UNSUPPORTED, FAILED, TIMEOUT, NOT_APPLICABLE and UNKNOWN. |
| `status` | Aggregate file coverage. Mixed observations can be PARTIAL. Any unknown or unmapped observation prevents an ANALYZED summary. Whole-adapter failures and timeouts retain precedence. |
| `unmapped_observations` | Ancillary paths that cannot be joined to a projected file. The raw values are withheld. Invalid finding paths cannot become evidence. |

Semgrep exposes scanned paths, reported skips, and file errors. Parse failures override a scanned-path entry. Valid findings survive partial parses while the adapter reports FAILED. Gitleaks identifies match locations. Trivy and OSV expose manifest or package targets, and Syft can expose artifact locations. Scorecard reports a local check without per-file completeness. An observed path establishes only the tool's stated scope. Custom binaries, parser recovery and unsupported input can leave additional gaps.

Native Semgrep and Gitleaks matches on the same line retain separate one-based Unicode columns when the scanner provides a location. The catalog Gitleaks version counts the preceding LF after line one. RepoAudit compensates for that offset and keeps raw scanner coordinates in `scanner_evidence`. Overrides must supply compatible UTF-8 byte positions. No raw secret, match text or parser diagnostic is copied into the file receipt.

## Paired offline experiment

[The fixture](../../tests/unit/test_projection_v030.py) has 20 inert text files, including eight Python `eval` calls. Its synthetic Git revision is `5bce056b89f1b94fb50ada0b175c5a5b20209303`. Each row used the [locked Semgrep 1.189.0 image](../../src/repoaudit/scanner-lock.json), one CPU, 1 GiB, 64 PIDs, no network and no database. A small observer inspected the disposable input mount and counted native `paths.scanned`. Times include staging and cleanup. Peak RSS measures the Python process in bytes. Single observations include startup and cache variance.

| Profile | Projected | Scanned | Python locations matched | Wall seconds | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| a9a5dbf baseline | 4 | 2 | 2/8 | 1.2303 | 52,396,032 |
| Candidate projection with identical legacy arguments and policy | 13 | 8 | 8/8 | 1.1424 | 53,542,912 |
| Candidate with expanded policy and catalog flags | 13 | 10 | 8/8 | 1.2035 | 53,329,920 |

The six recovered locations are in `.ci/a.py`, `.hidden/a.py`, `.startup.py`, `semgrep_client.py`, `syft-internal.py` and `trivy_adapter.py`. The expanded run also listed the Go and TypeScript files as scanned. Its other three projected inputs remained UNKNOWN. The seven scanner controls were EXCLUDED. The experiment tests input delivery and retention of known syntax. It does not estimate vulnerability prevalence, false positives or production recall.

Legacy policy SHA256 is `880e1f59165fae050272f83204e03657cb3041948881798e542f788d5841d4e4`. The expanded run used `186d85e2efeac6246c810d803ae5749674d765c2259de7e6d7344aeb0f755364`.

Run the candidate regression with prepared images in a trusted checkout.

```sh
REPOAUDIT_INTEGRATION_STATE="$HOME/.repoaudit" uv run --frozen pytest -q tests/unit/test_projection_v030.py tests/integration/test_official_scanners.py
```

<details>
<summary>Reproduce all three profiles with an existing a9a5dbf worktree at $BASE</summary>

Run from the candidate checkout. The comparison selects the same local Unix socket for both versions. Only the middle profile swaps in the verified legacy policy and removes the two newer Semgrep flags within the test process.

```sh
for mode in baseline projection expanded; do
  project=.
  if [ "$mode" = baseline ]; then project="$BASE"; fi
  uv run --frozen --project "$project" - "$mode" <<'PY'
import asyncio, hashlib, json, resource, runpy, sys, time
from pathlib import Path
from repoaudit import scanners as a
from repoaudit.acquisition import Snapshot, snapshot_commit
from repoaudit.analysis import analyze
from repoaudit.config import Config
mode = sys.argv[1]
fixture = runpy.run_path("tests/unit/test_projection_v030.py")["projection_fixture"]()
snap = Snapshot("fixture", files=fixture)
snap.commit = snapshot_commit(snap.files)
report = analyze(snap, "standard")
cfg = Config(scanner_images={"semgrep": a.CATALOG["semgrep"]["image"]})
host = runpy.run_path("src/repoaudit/docker_host.py")["docker_host"]()
legacy = Path("tests/fixtures/semgrep/v0211.yaml").read_bytes()
capture = a.capture
result = {"mode": mode, "commit": snap.commit}
async def measure(args, timeout):
    args[1] = host
    if "run" not in args:
        return await capture(args, timeout)
    source, policy = [Path(arg.rsplit(":", 2)[0]) for arg in args if arg.endswith((":/scan:ro", ":/policy:ro"))]
    result["projected"] = sum(p.is_file() for p in source.rglob("*"))
    policy = (policy / "semgrep.yaml").read_bytes()
    if mode != "expanded":
        assert policy == legacy
    result["policy"] = hashlib.sha256(policy).hexdigest()
    if mode == "projection":
        args.remove("--verbose")
        args.remove("--x-ignore-semgrepignore-files")
    code, out = await capture(args, timeout)
    result["scanned"] = len(json.loads(out)["paths"]["scanned"])
    return code, out
if mode == "projection":
    digest = hashlib.sha256(legacy).hexdigest()
    assert digest == "880e1f59165fae050272f83204e03657cb3041948881798e542f788d5841d4e4"
    a.policy_bytes = lambda: legacy
    a.provenance = lambda: {"sha256": digest}
a.capture = measure
start = time.monotonic()
asyncio.run(a.scanners(snap, report, cfg, True))
result["seconds"] = round(time.monotonic() - start, 4)
result["rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
result["matched_files"] = sorted(f.evidence.file for f in report.findings if f.id == "semgrep/policy.dynamic-evaluation")
assert next(c.status for c in report.checks if c.name == "semgrep") == "FINDINGS"
print(json.dumps(result))
PY
done
```

</details>
