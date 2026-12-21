import os
import re
import stat
import tomllib
from datetime import date
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class PinnedBinary(BaseModel):
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class PricingMetadata(BaseModel):
    cached_input_usd_per_million: float | None = Field(
        default=None, ge=0, allow_inf_nan=False
    )
    cache_write_usd_per_million: float | None = Field(
        default=None, ge=0, allow_inf_nan=False
    )
    pricing_source: str | None = Field(default=None, max_length=500)
    pricing_updated_at: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")

    @field_validator("pricing_updated_at")
    @classmethod
    def pricing_date(cls, value: str | None) -> str | None:
        if value:
            date.fromisoformat(value)
        return value

    @field_validator("pricing_source")
    @classmethod
    def pricing_reference(cls, value: str | None) -> str | None:
        if value:
            u = urlsplit(value)
            if (
                u.scheme != "https"
                or not u.hostname
                or u.username
                or u.password
                or u.query
                or u.fragment
            ):
                raise ValueError(
                    "use a public HTTPS price reference without credentials or query"
                )
        return value


class ModelPricing(PricingMetadata):
    model_config = ConfigDict(extra="forbid")
    input_usd_per_million: float = Field(gt=0, allow_inf_nan=False)
    output_usd_per_million: float = Field(gt=0, allow_inf_nan=False)


ScannerName = Literal[
    "gitleaks", "semgrep", "trivy", "syft", "scorecard", "osv-scanner"
]
ScannerSeconds = Annotated[int, Field(strict=True, ge=1, le=180)]


class Config(PricingMetadata):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["disabled", "openai", "anthropic", "compatible", "ollama"] = (
        "disabled"
    )
    api_type: Literal["auto", "chat_completions", "responses"] = "auto"
    endpoint: str = ""
    model: str = ""
    allow_send: bool = False
    max_tokens: int = Field(default=300, ge=32, le=4096)
    candidates: int = Field(default=8, ge=1, le=64)
    token_budget: int = Field(default=16000, ge=1, le=1_000_000)
    context_window: int = Field(default=16384, ge=256, le=1_000_000)
    max_input_tokens: int = Field(default=10000, ge=64, le=500_000)
    max_requests: int = Field(default=8, ge=1, le=128)
    retries: int = Field(default=1, ge=0, le=3)
    requests_per_minute: int = Field(default=120, ge=1, le=600)
    cost_budget_usd: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    input_usd_per_million: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    output_usd_per_million: float | None = Field(
        default=None, gt=0, allow_inf_nan=False
    )
    model_pricing: dict[str, ModelPricing] = Field(default_factory=dict)
    response_cache_seconds: int = Field(default=0, ge=0, le=86400)
    concurrency: int = Field(default=2, ge=1, le=8)
    timeout: int = Field(default=45, ge=1, le=180)
    flow_seconds: int = Field(default=75, ge=1, le=180)
    flow_expressions: int = Field(default=2_000_000, ge=1000, le=8_000_000)
    text_budget_mib: int = Field(default=128, ge=1, le=512)
    scanner_timeouts: dict[ScannerName, ScannerSeconds] = {
        "gitleaks": 180,
        "scorecard": 90,
    }
    scanner_parallelism: int = Field(default=1, ge=1, le=6)
    scanner_images: dict[str, str] = {}
    scanner_binaries: dict[str, PinnedBinary] = {}
    disabled_scanners: list[str] = []

    @model_validator(mode="after")
    def valid(self) -> "Config":
        if self.api_type != "auto" and self.provider != "openai":
            raise ValueError("explicit API type requires the OpenAI adapter")
        if self.cost_budget_usd is not None and (
            self.input_usd_per_million is None or self.output_usd_per_million is None
        ):
            raise ValueError("cost cap requires explicit model pricing")
        if self.provider == "ollama" and urlsplit(self.endpoint).hostname not in {
            "localhost",
            "::1",
            "127.0.0.1",
        }:
            raise ValueError("local provider requires loopback")
        for image in self.scanner_images.values():
            if not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", image):
                raise ValueError("scanner images require immutable digest")
        if self.provider != "disabled":
            u = urlsplit(self.endpoint)
            if (
                not self.model
                or u.username
                or u.password
                or u.query
                or u.fragment
                or not u.hostname
                or (
                    u.scheme != "https"
                    and not (
                        u.scheme == "http"
                        and u.hostname in {"127.0.0.1", "::1", "localhost"}
                    )
                )
            ):
                raise ValueError(
                    "configure model and trusted HTTPS or loopback endpoint"
                )
        return self


def state_dir() -> Path:
    return Path(os.environ.get("REPOAUDIT_HOME", Path.home() / ".repoaudit")).absolute()


def load() -> Config:
    path = private_state() / "config.toml"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return Config()
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            raise ValueError("untrusted configuration")
        data = f.read(65537)
        if len(data) > 65536:
            raise ValueError("configuration size limit")
        return Config.model_validate(tomllib.loads(data.decode()))


def private_state() -> Path:
    root = state_dir()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("state directory must be private and user-owned")
    return root


def separate_state(target: str) -> None:
    if "://" not in target:
        source = Path(target).resolve()
        state = state_dir().resolve()
        if state.is_relative_to(source) or source.is_relative_to(state):
            raise ValueError("target and private state must be disjoint")
