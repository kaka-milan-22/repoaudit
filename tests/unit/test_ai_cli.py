import json
import re

import httpx
import pytest
from typer.testing import CliRunner

from repoaudit.cli import app

ENDPOINT = "https://api.openai.com/v1/chat/completions"
TARGET = "tests/fixtures/suspicious"


def run(*flags):
    return CliRunner().invoke(app, ["scan", TARGET, "--format", "json", *flags])


@pytest.fixture
def configured(monkeypatch, tmp_path):
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    path = root / "config.toml"
    path.write_text(
        f'provider="openai"\nendpoint="{ENDPOINT}"\nmodel="base"\nallow_send=true\n'
        "max_requests=1\nretries=0\n"
    )
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-value")
    requests = []

    def reply(request):
        requests.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    original = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: original(transport=httpx.MockTransport(reply), **kw),
    )
    return path, requests


@pytest.mark.parametrize(
    "flags",
    [[], ["--no-ai"], ["--offline"], ["--preview-ai"], ["--ai", "--preview-ai"]],
)
def test_static_and_preview_do_not_send(configured, flags):
    _, requests = configured
    result = run(*flags)
    assert result.exit_code == 0, result.output
    assert not requests
    report = json.loads(result.stdout)
    assert (
        next(c["status"] for c in report["checks"] if c["name"] == "semantic")
        == "SKIPPED"
    )


@pytest.mark.parametrize(
    "flags,message",
    [
        (["--ai", "--no-ai"], "cannot be used together"),
        (["--ai", "--offline"], "cannot be used together"),
        (["--model", "other"], "requires --ai"),
        (["--ai", "--level", "quick"], "standard or deep"),
    ],
)
def test_conflicts(configured, flags, message):
    _, requests = configured
    result = run(*flags)
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert result.exit_code == 2 and message in plain and not requests


def test_unconfigured():
    result = run("--ai")
    assert result.exit_code == 2 and "repoaudit config init" in result.output


@pytest.mark.parametrize("flags,model", [([], "base"), (["--model", "other"], "other")])
def test_explicit_ai_route(configured, flags, model):
    path, requests = configured
    before = path.read_bytes()
    result = run("--ai", *flags)
    assert result.exit_code == 0 and len(requests) == 1
    req = requests[0]
    assert (
        str(req.url) == ENDPOINT
        and req.headers["Authorization"] == "Bearer unit-test-value"
    )
    assert json.loads(req.content)["model"] == model and before == path.read_bytes()
    assert "unit-test-value" not in result.output


def test_authorization_and_key(configured, monkeypatch):
    path, requests = configured
    monkeypatch.delenv("OPENAI_API_KEY")
    assert "OPENAI_API_KEY" in run("--ai").output
    path.write_text(path.read_text().replace("allow_send=true", "allow_send=false"))
    assert "allow_send" in run("--ai").output and not requests


def test_budget_with_override(configured):
    path, requests = configured
    with path.open("a") as f:
        f.write(
            "cost_budget_usd=0.00001\ninput_usd_per_million=1\noutput_usd_per_million=1\n"
        )
    result = run("--ai", "--model", "other")
    assert result.exit_code == 2 and "model_pricing" in result.output
    with path.open("a") as f:
        f.write(
            "[model_pricing.other]\ninput_usd_per_million=500\noutput_usd_per_million=500\n"
        )
    result = run("--ai", "--model", "other")
    assert result.exit_code == 0 and not requests
    assert json.loads(result.stdout)["configuration"]["output_usd_per_million"] == 500
