# Boundary detection rules

Standard and deep scans inspect up to 256 KiB per source file. Each structural finding carries a primary source-line SHA256, ordered supporting locations, the observed context, a conditional impact statement and a remediation. The report binds these locations to its snapshot commit. An operation on the right line still requires semantic review.

| Rule | Evidence required | Important limits |
| --- | --- | --- |
| RA-DOM-CONTEXT · CWE-79 | A supported external browser value or network-response expression flows into a markup sink. The analysis distinguishes fragment insertion, text, attributes, event handlers and URL attributes. | Scripts embedded in HTML are parsed as JavaScript. The bounded template-context recognizer covers common quoted attributes. Server-side template rendering, complex HTML tokenization, content policies, input validation and runtime control are outside the model. |
| RA-CREDENTIAL-ERROR · CWE-209 / CWE-200 / CWE-532 | A credential-designated field, variable or environment lookup contributes to a request URL. A modeled Go HTTP operation yields an error which is returned, wrapped, logged or used in an HTTP error response. | Transport failure is a precondition. The analyzer resolves selected concrete operations and simple same-file error returns. It cannot generally resolve interfaces, cross-package dispatch, custom loggers, response encoders or persistent storage. |
| RA-TMP-SHARED · CWE-377 / CWE-379 / CWE-59 / CWE-367 | A recognizable shared temporary path or unreserved name reaches a nonexclusive create, reuse or write operation. A separate Python existence check on the same expression provides additional race evidence. | Shell matching covers selected commands and simple bindings. Python and Go use syntax trees. Effective ownership, umask, link state, ACLs, prior directory creation and a successful race require additional evidence. |

A dynamic HTML assignment with an unresolved identifier can appear as an INFO capability. A literal DOM text write, static event-listener registration, header-only authentication or secure temporary-file API does not establish one of these weaknesses. Unknown sanitizer behavior and missing callers remain open questions. Findings are bounded to 64 unique rule/context locations per file. Truncated analyses and unsupported IR observations should be reviewed alongside the report. Generic rule hits may coexist with these structural checks.

## Reproduce the benchmarks

Run `uv run tools/detection_benchmark.py` for the labeled development cases. For the external evaluation, download the three files listed in `docs/v0.2.6/heldout-inputs.json` from Semgrep's rule repository at commit `8eb1ac1eaf0926a8b0434a68552f74edcda40db4`. Save each file under its basename in a separate directory and run `uv run tools/detection_benchmark.py --heldout DIRECTORY`. The runner checks each Git blob ID before reading upstream ruleid/ok labels. Cases are parsed as data. [Results and scope](v0.2.6/validation.md)

The three original upstream files are now development regressions. The new independent corpus has its own frozen protocol and blob manifest. Call-aware markup analysis is limited to observed arguments and selected callback boundaries. Unbound parameters can still produce an unresolved capability. [Independent protocol and matching policy](v0.2.6/evaluation-protocol.md)

## Credential and transfer coverage

Credential path operands are classified in the context of modeled reads. Examples include Git and selected cloud credential stores, Kubernetes service account tokens, browser cookie databases, wallet files and dotenv files. Config names alone do not establish a transfer. Deep IR follows selected Python module aliases, named callbacks passed as values, named Node API imports, and exported Go functions in the same module. It records evidence for selected compression and serialization steps, HTTP payloads and URLs, DNS lookups and process arguments. The modeled Shell upload consists of one literal curl invocation in an otherwise empty or comment-only script. [Case-level results](static-audit/report.md)
