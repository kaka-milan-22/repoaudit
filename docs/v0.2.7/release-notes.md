# RepoAudit v0.2.7

RepoAudit traces browser window names into markup text, direct Relay mutation and subscription response setters into a component's rendered state, and the browser Location stringifier at supported string boundaries.

| Frozen dataset and revision | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Development baseline 47ee4aa | 17 | 0 | 14 | 12 | 100% | 58.62% | 73.91% |
| Window name and branches b05c769 | 25 | 0 | 14 | 4 | 100% | 86.21% | 92.59% |
| Relay state f09461b | 27 | 0 | 14 | 2 | 100% | 93.10% | 96.43% |
| Location stringification 91ec430 | 28 | 0 | 14 | 1 | 100% | 96.55% | 98.25% |
| Independent validation, final detector | 1 | 0 | 4 | 21 | 100% | 4.55% | 8.70% |

## Development evidence

The first change recovered dom.js line 4 and sanitiser.js lines 19, 23, 30, 33, 38, 45 and 48. Line 19 retains the upstream MISSING: Alert label. The branch check recognizes a stateless HTML metacharacter class and the same identifier in an immediate branch at a supported HTML text sink. It does not certify arbitrary regexes, replacements or execution contexts.

The second change recovered testReactRelay.tsx lines 88 and 113. It requires named imports, immutable component-local hook bindings, a resolvable registration and a direct setter call carrying the response or its field. Indirect setters and general cross-component or asynchronous dataflow remain outside this model.

The third change recovered string-manipulations.js line 3. Line 9 remains the only development FN with its upstream positive label intact. The absolute URL in document.location.href is a nonnumeric string. String.fromCharCode applies ToUint16, so that single argument produces U+0000. This expression supplies no evidence of controllable HTML characters. [ECMAScript String.fromCharCode](https://tc39.es/ecma262/multipage/text-processing.html#sec-string.fromcharcode) · [HTML Location](https://html.spec.whatwg.org/multipage/nav-history-apis.html#the-location-interface)

All 17 baseline positives were retained. The strict message-origin early return also passed its separate regression. [Development cases and per-commit finding changes](https://github.com/kaka-milan-22/repoaudit/blob/v0.2.7/docs/v0.2.7/development-results.json)

## Independent evidence

Four additional files from the same upstream CodeQL revision were frozen before editing the detector. All 26 selected sink lines were scored after the third detector change. The set measures transfer to other fixtures in the same suite. Its selection and labels are visible, and it is small. All scoring used static text, exact sink lines and verified evidence digests.

The sole TP was event-handler-receiver.js line 2. Misses were clipboard.ts lines 15, 50 and 73, json-stringify.jsx lines 31 and 35, and dates.js lines 11, 12, 13, 16, 18, 21, 37, 38, 39, 40, 48, 49, 50, 57, 59 and 61. These paths involve clipboard/drag data, JSON serialization and date-formatting APIs. The four negative cases were clear. No detector was adjusted using these results. [Frozen files, hashes, labels and scoring policy](https://github.com/kaka-milan-22/repoaudit/blob/v0.2.7/docs/v0.2.7/independent-inputs.json) · [Independent per-sink results](https://github.com/kaka-milan-22/repoaudit/blob/v0.2.7/docs/v0.2.7/independent-results.json)

## Install

```sh
uv tool install https://github.com/kaka-milan-22/repoaudit/releases/download/v0.2.7/repoaudit-0.2.7-py3-none-any.whl
repoaudit --version
```
