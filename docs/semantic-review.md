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
