# Browser boundary results

| Corpus | Revision | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Frozen API-derived validation | Baseline | 0 | 0 | 16 | 12 | undefined | 0 | 0 |
| Frozen API-derived validation | Candidate | 12 | 0 | 16 | 0 | 1 | 1 | 1 |
| Published Semgrep samples (development) | Candidate | 1 | 0 | 10 | 1 | 1 | 0.5 | 0.6667 |

The validation baseline missed V01–V06, V13–V15, and V21–V23. The candidate
had no FP or FN on this small, non-blind synthetic validation set. The
development miss at react-dangerouslysetinnerhtml.tsx:11 remains an upstream
positive. Line 11 creates the props object and line 12 is the sink. Neither
line received a security finding because the caller and the origin of
`foo.bar` are absent. The DOM example was detected at dom-based-xss.js:2.
There were no off-label security findings in the two development files.

Per-example records are in baseline.json, candidate.json and development.json.
Reproduce with `uv run --locked python tools/browser_boundary_validation.py`.
For development, use the two byte-exact files pinned by
`docs/v0.2.6/independent-inputs.json` and run
`uv run --locked python tools/detection_benchmark.py --independent DIRECTORY`.
The flag is the historical CLI name and identifies the two now-public inputs.

The React model handles direct intrinsic JSX and host-tag React.createElement
with statically known markup fields and simple local aliases. It does not
resolve named factory imports, custom component rendering, general spreads,
computed properties, arbitrary object mutation or cross-file callers.
Unknown transforms can interrupt a trace without proving sanitization.
The browser binding checks are conservative across the file. Source reachability
and runtime rendering remain review questions. No fixture or audited project
was executed. Historical v0.2.6 benchmark files were preserved.
