# Experimental semantic review

Use `repoaudit scan TARGET --preview-ai` to inspect bounded redacted evidence locally. A standard or deep scan requires both `--ai` and a trusted provider configuration with `allow_send = true` to send evidence. The default scan, `--no-ai`, offline audit and preview make zero provider requests.

## Provider configuration

Run `repoaudit config init` and edit the private TOML it creates. For example:

```toml
provider = "openai"
api_type = "responses"
endpoint = "https://api.openai.com/v1/responses"
model = "gpt-6.2-sol"
allow_send = true
max_tokens = 1500
max_input_tokens = 12000
context_window = 16384
token_budget = 28000
max_requests = 2
concurrency = 1
retries = 0
```

Supply the official API key through OPENAI_API_KEY. For Chat Completions select `chat_completions` and set the full endpoint to `https://api.openai.com/v1/chat/completions`. The default `auto` selects Responses for an OpenAI endpoint ending in /responses and retains the existing protocol elsewhere. The endpoint is never rewritten. The Ollama adapter expects its loopback OpenAI-compatible chat endpoint. The compatible and Anthropic adapters retain their prior contracts.

The first uncached admitted candidate doubles as a protocol probe. Every outbound attempt reserves the serialized request size in bytes plus overhead and the full output allowance. Retries share the request, token and configured cost caps. With a monetary cap, supply trusted model-specific input and output USD prices per million tokens. Provider usage can be missing. Reported reasoning tokens are included in output tokens. Both OpenAI protocols request strict structured output and set store to false. The provider's separate data retention policies still apply.

## Reading a report

The JSON report records admission decisions in metadata.semantic_admission. Candidate filtering retains the original static evidence. OpenAI error diagnostics use a fixed vocabulary. The adapter discards arbitrary provider error text. Authentication, quota, model and schema errors stop queued work. Requests already in flight may complete.

Each citation identifies a redacted line, file and source-line digest within the audited commit. Dependency packets include bounded version events, available import evidence and the matched Go declaration when available. Tree-sitter retrieves a declaration and nearby statements within the enclosing function. Verified flow steps take precedence. Static import references leave runtime exposure open.

Read execution_status, evidence_validation_status and analysis_status separately. A validated answer can be incorrect or inconclusive. Effective classification rate uses validated annotations as its denominator. Admission rate uses all candidates. Token use is measured by the provider. Costs require configured prices. A semantic annotation never changes the deterministic finding or risk classification.

## Usage, admission budgets and client-side cost estimates

Reports record the requested model, returned models, wire protocol, request count, successful protocol responses, retries, cache hits, per-attempt latency, elapsed review time and reported usage coverage. Latency is in seconds. Use usage_reported_requests and usage_complete when interpreting totals across several requests. A response-cache hit sends no provider request.

Input totals include cache reads. Anthropic's separate cache-write and cache-read counters are added to fresh input to normalize that total. Output totals include reported reasoning tokens. Read and reasoning counters must not be added to the totals again. Missing provider details appear as Unknown. Token reservations use serialized bytes, overhead and maximum output tokens. remaining_admission_budget measures remaining conservative capacity.

Configure the trusted per-million input and output rates in the private TOML. Add cached_input_usd_per_million and cache_write_usd_per_million for chargeable cache categories. Supply pricing_source as a public HTTPS price reference and pricing_updated_at as a calendar date. The same fields are accepted in a model_pricing override. RepoAudit does not fetch prices. Refresh them when your provider or contract changes. Existing input/output prices can continue to constrain admission. Dollar estimates require provenance, usable usage from every sent request, and prices for reported chargeable categories.

Estimated usage cost is the sum of fresh input, cache read, cache write and output charges, divided by one million. Admission uses the highest configured input rate for each reserved input token. Unit costs divide estimated usage cost by sent requests, validated annotations or effective classifications. An absent denominator yields Unknown. The estimate excludes taxes, account discounts and provider-side adjustments.

## v0.2.11 context and independent checks

```sh
repoaudit scan . --level deep --preview-ai
repoaudit scan . --level deep --preview-ai --independent --format json
repoaudit scan . --level deep --ai --independent --model gpt-6.2-sol
```

Preview requires a local snapshot. It builds the wire body without credential headers, external requests or reading the response cache. Inspect `metadata.ai_preview`, `semantic_reviews[].preview` and `metadata.ai_preview_expansions`. Estimates assume cold cache, one initial attempt, roughly four serialized bytes per input token and maximum output. Admission uses the stricter byte reservation. Unpriced work has a null estimate. Actual requests depend on cache hits, failures, retries and remaining limits. Previews cannot authorize transmission.

The primary line and its immediate neighbors remain. Evidence prioritizes static flow steps, relevant definitions and conditions, then bounded function context and deep IR call hints. Shell packets use a fixed vocabulary, masked variable references and operation labels for file lists, temporary HOME setup, cleanup, startup writes and reads. File roles and lexical hints can be wrong. No test or backup exemption applies. The first local context pass normally takes up to seven citations. Flow and advisory evidence can occupy the full twelve. One validated INSUFFICIENT_EVIDENCE response may trigger a larger packet with additional lines after initial tasks. A failed expansion preserves the original opinion. The hard limit is twelve citations per packet. Transport retries and expansions use the same request, token, time and monetary controls.

Execution of `--independent` requires explicit `--ai` at standard or deep level. Finding Review gets first choice of candidate slots. At most eight additional file/property pairs fit in the remaining slots. The local selector uses supported source files and selected build inputs up to 256 KiB, security keywords, branches, flow sinks, and narrow hints derived from SECURITY or README. Matching document topics are hints only. Raw document instructions are withheld. The ten topics are authentication, authorization, trust boundaries, secret handling, sensitive data protection, TLS, logging, file permissions, dependency trust and secure defaults. Sampling can miss relevant code or select unrelated behavior.

Read `metadata.independent_audit` for eligible files, selection and validated results. Analyzed modules count validated responses including inconclusive ones. Reviewed properties count distinct topics. SUPPORTED and CONTRADICTED are model opinions about the selected property. NEEDS_MANUAL_REVIEW and INSUFFICIENT_EVIDENCE leave it open. Unselected, unadmitted and failed tasks count as NOT_ANALYZED. Each accepted answer must echo the supplied property, file label, line and exact redacted primary quote with citation 1. The local manifest binds the quote to the snapshot digest. Neither citations nor a successful API response verify the model's reasoning. The provider cannot add findings, run tools or change the audit verdict.
