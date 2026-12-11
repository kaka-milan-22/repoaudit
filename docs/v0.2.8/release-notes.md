# RepoAudit v0.2.8

RepoAudit can import CodeQL SARIF 2.1.0 or run CodeQL locally on a JavaScript/TypeScript snapshot. Both modes use the same importer. JSON and HTML retain each scanner’s rule, severity and ordered evidence, including Source → Sink paths where the producer supplied them.

## Usage

```sh
repoaudit scan ./project --offline --codeql-sarif ./results.sarif --format html --output imported.html
repoaudit scan ./project --offline --codeql --format json --output scanned.json
```

Select one CodeQL mode per scan. Import requires only the SARIF file and its matching source snapshot. Automatic analysis is opt-in. Prepare a local CodeQL bundle, put its executable on PATH, and make Node.js available for TypeScript extraction. The validated CLI was 2.27.6. The bundle must include the exact query pack `codeql/javascript-queries@2.5.2` under its `qlpacks` directory. RepoAudit checks the pack manifest, selects `codeql-suites/javascript-code-scanning.qls` and uses the default threat model. It extracts projected JS/TS source in a private temporary directory with `--build-mode=none` and disables query downloads. Project dependency installation and project build scripts are excluded.

For `js/xss` and `RA-DOM-CONTEXT`, correlation requires matching snapshot location, HTML fragment semantics and a CodeQL column span covering the operand of the same simple DOM write. Ambiguous and columnless findings stay separate. JSON reports both the raw SARIF counts and the final display count.

## Prior offline acceptance

The feature at `843fc49` was validated with a real CLI under a network-deny policy. Its automatic scan and manual import of the resulting SARIF agreed on findings, shared check statuses and evidence. Across the four frozen fixtures, all 22 positive sinks were traceable and all four negative sinks were clear of CodeQL alerts. Four additional alerts at `clipboard.ts` lines 24, 29, 33 and 99 remained visible. [Frozen fixture hashes and labels](https://github.com/kaka-milan-22/repoaudit/blob/9090729e00c91fa2e62c7a31c1e8279661ff0942/docs/v0.2.7/independent-inputs.json)

The 26 CodeQL alerts and one RepoAudit finding produced 26 displayed findings. The sole merge was the `innerHTML` write at `event-handler-receiver.js:2`, where CodeQL's UTF-16 columns [31, 84) cover the entire assigned operand. Both reports retained the clipboard path from line 43, column 22 through line 43, column 15 to line 50, column 29.

## Install

```sh
uv tool install https://github.com/kaka-milan-22/repoaudit/releases/download/v0.2.8/repoaudit-0.2.8-py3-none-any.whl
repoaudit --version
```

## Release preparation checks

The local 0.2.8 packaging run passed locked environment sync, Ruff lint and formatting, mypy, and pytest (398 passed, 11 skipped). Ten skipped cases require prepared attestation inputs and one requires the official scanner images and local databases. The locked dependency audit reported no known vulnerabilities or adverse project statuses across 37 packages. The real offline CodeQL results above come from the earlier feature acceptance.
