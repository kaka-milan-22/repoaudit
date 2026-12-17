"""Wire protocols for trusted, explicitly configured model endpoints."""

import json
import os
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from .config import Config


def request(
    c: Config,
    p: dict[str, object],
    SYSTEM: str,
    schema_factory: Callable[[], dict[str, Any]],
    *,
    preview: bool = False,
) -> tuple[dict[str, str], dict[str, object]]:
    headers = {}
    messages = [{"role": "user", "content": json.dumps(p)}]
    body: dict[str, object] = {
        "model": c.model,
        "messages": messages,
        "max_tokens": c.max_tokens,
    }
    if c.provider == "openai":
        schema = schema_factory()
        schema["required"] = list(schema["properties"])
        # Limit identifiers to the packet. The validator still checks the returned
        # primary quote, source digest and the full citation list independently.
        provided = p.get("evidence")
        if isinstance(provided, dict) and "$defs" in schema:
            base = schema["$defs"]["Observation"]
            fields = base["properties"]

            def variant(
                observation: dict[str, object], citation: dict[str, object]
            ) -> dict[str, object]:
                return {
                    **base,
                    "properties": {
                        **fields,
                        "observation": observation,
                        "citation": citation,
                    },
                }

            schema["$defs"]["Observation"] = {
                "anyOf": [
                    variant(
                        fields["observation"],
                        {"type": "string", "enum": list(provided)},
                    ),
                    variant(
                        {"type": "string", "enum": ["Unknown"]},
                        {"type": "null"},
                    ),
                ]
            }
        schema["properties"]["classification"].pop("default", None)
        body["max_completion_tokens"] = body.pop("max_tokens")
        body["store"] = False
        body["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "semantic_review",
                "strict": True,
                "schema": schema,
            },
        }
    if c.provider == "anthropic":
        if not preview:
            headers = {
                "x-api-key": os.environ.get(
                    "ANTHROPIC_API_KEY"
                    if urlsplit(c.endpoint).hostname == "api.anthropic.com"
                    else "REPOAUDIT_PROVIDER_KEY",
                    "",
                ),
                "anthropic-version": "2023-06-01",
            }
        body["system"] = SYSTEM
    else:
        messages.insert(0, {"role": "system", "content": SYSTEM})
        key_name = (
            "OPENAI_API_KEY"
            if c.provider == "openai"
            and urlsplit(c.endpoint).hostname == "api.openai.com"
            else "REPOAUDIT_PROVIDER_KEY"
        )
        if not preview and c.provider != "ollama" and os.environ.get(key_name):
            headers["Authorization"] = "Bearer " + os.environ[key_name]

    if c.provider == "openai" and (
        c.api_type == "responses"
        or (
            c.api_type == "auto"
            and urlsplit(c.endpoint).path.rstrip("/").endswith("/responses")
        )
    ):
        fmt = body["response_format"]
        assert isinstance(fmt, dict)
        body = {
            "model": c.model,
            "store": False,
            "instructions": SYSTEM,
            "input": json.dumps(p),
            "max_output_tokens": c.max_tokens,
            "text": {"format": {"type": "json_schema", **fmt["json_schema"]}},
        }
    return headers, body


class WireError(ValueError):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def answer(obj: dict[str, Any], body: dict[str, object], provider: str) -> str:
    if "max_output_tokens" in body:
        if obj.get("status") == "incomplete":
            raise WireError("response_truncation")
        if obj.get("status") != "completed":
            raise WireError("invalid_response")
        parts = [
            part
            for item in obj["output"]
            if item.get("type") == "message"
            for part in item["content"]
        ]
        if any(part.get("type") == "refusal" for part in parts):
            raise WireError("provider_refusal")
        return "".join(
            part["text"] for part in parts if part.get("type") == "output_text"
        )
    if provider == "anthropic":
        if obj.get("stop_reason") == "max_tokens":
            raise WireError("response_truncation")
        if obj.get("stop_reason") == "refusal":
            raise WireError("provider_refusal")
        return "".join(
            p["text"] for p in obj["content"] if p.get("type", "text") == "text"
        )
    choice = obj["choices"][0]
    if choice.get("finish_reason") == "length":
        raise WireError("response_truncation")
    if (
        choice["message"].get("refusal")
        or choice.get("finish_reason") == "content_filter"
    ):
        raise WireError("provider_refusal")
    return str(choice["message"]["content"])


def failure(status: int, raw: bytes) -> dict[str, object]:
    try:
        error = json.loads(raw)["error"]
        code = error.get("code")
        kind = error.get("type")
        param = error.get("param")
    except (ValueError, AttributeError, TypeError, KeyError):
        code = kind = param = None
    known = (
        "unsupported_parameter",
        "invalid_json_schema",
        "invalid_api_key",
        "model_not_found",
        "insufficient_quota",
        "invalid_request_error",
        "rate_limit_exceeded",
        "unsupported_value",
    )
    reason = {
        401: "authentication_failure",
        403: "permission_denied",
        404: "model_or_endpoint_not_found",
        429: "rate_limit",
        400: "invalid_request_schema",
    }.get(status, "provider_http_failure")
    if code in (
        "insufficient_quota",
        "model_not_found",
        "unsupported_parameter",
        "unsupported_value",
    ):
        reason = str(code)
    return {
        "http_status": status,
        "reason": reason,
        "message": reason.replace("_", " "),
        "provider_error_code": code if code in known else None,
        "provider_error_type": kind if kind in known else None,
        "unsupported_parameter": param
        if param
        in (
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "temperature",
            "text.format",
            "response_format",
            "store",
        )
        else None,
        "retryable": status in (429, 500, 502, 503, 504)
        and reason != "insufficient_quota",
    }


def usage(obj: dict[str, Any]) -> tuple[dict[str, int], int, bool] | None:
    stats = obj.get("usage")
    if not isinstance(stats, dict) or not any(
        k in stats
        for k in (
            "total_tokens",
            "input_tokens",
            "prompt_tokens",
            "completion_tokens",
            "output_tokens",
        )
    ):
        return None

    def count(value: object) -> int:
        if type(value) is not int or not 0 <= value <= 100_000_000:
            raise WireError("invalid_response")
        return value

    counts = {
        "input": count(stats.get("prompt_tokens", stats.get("input_tokens", 0))),
        "output": count(stats.get("completion_tokens", stats.get("output_tokens", 0))),
    }
    for key, chat, other, field in (
        (
            "cached_input",
            "prompt_tokens_details",
            "input_tokens_details",
            "cached_tokens",
        ),
        (
            "reasoning",
            "completion_tokens_details",
            "output_tokens_details",
            "reasoning_tokens",
        ),
    ):
        detail = stats.get(chat) or stats.get(other) or {}
        if not isinstance(detail, dict):
            raise WireError("invalid_response")
        counts[key] = count(detail.get(field, 0))
    if "cache_read_input_tokens" in stats or "cache_creation_input_tokens" in stats:
        # Anthropic reports fresh input separately from cache reads and writes.
        counts["cached_input"] = count(stats.get("cache_read_input_tokens", 0))
        counts["cache_write"] = count(stats.get("cache_creation_input_tokens", 0))
        counts["input"] += counts["cached_input"] + counts["cache_write"]
    if (
        counts["cached_input"] > counts["input"]
        or counts["reasoning"] > counts["output"]
    ):
        raise WireError("invalid_response")
    counts["uncached_input"] = (
        counts["input"] - counts["cached_input"] - counts.get("cache_write", 0)
    )
    priced = ("prompt_tokens" in stats and "completion_tokens" in stats) or (
        "input_tokens" in stats and "output_tokens" in stats
    )
    return (
        counts,
        count(stats.get("total_tokens", counts["input"] + counts["output"])),
        priced,
    )
