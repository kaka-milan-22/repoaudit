import asyncio
import json
import os
import shutil
import signal
import sqlite3
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console

from . import storage
from .config import Config, load, private_state, separate_state
from .github_http import AcquisitionError
from .models import Report
from .orchestrator import audit
from .reporting import diff as compare
from .reporting import render, terminal
from .scanners import ADAPTERS, official_config

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)
config_app = typer.Typer()
app.add_typer(config_app, name="config")


def show_version(value: bool) -> None:
    if value:
        typer.echo(f"RepoAudit {version('repoaudit')}")
        raise typer.Exit()


@app.callback()
def main(
    version_flag: bool = typer.Option(
        False, "--version", callback=show_version, is_eager=True
    ),
) -> None:
    """Static repository security auditor."""


class ScanLevel(StrEnum):
    quick = "quick"
    standard = "standard"
    deep = "deep"


class Format(StrEnum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"
    html = "html"
    sarif = "sarif"


class AuditDeadlineExceeded(RuntimeError):
    """A whole-audit deadline must escape per-scanner timeout handling."""


@contextmanager
def deadline() -> Iterator[None]:
    def expired(signum: int, frame: object) -> None:
        raise AuditDeadlineExceeded("audit time limit exceeded")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(420)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def review_config(config: Config, model: str | None) -> Config:
    if config.provider == "disabled":
        raise typer.BadParameter(
            "AI provider is not configured. Run 'repoaudit config init', then edit "
            "config.toml and set provider, endpoint, model, budget and allow_send."
        )
    if not config.allow_send:
        raise typer.BadParameter(
            "AI sending is disabled. Review the configured endpoint and set allow_send = true in config.toml."
        )
    if model is None or model == config.model:
        return config
    if not model.strip() or model != model.strip() or not model.isprintable():
        raise typer.BadParameter(
            "Expected a non-empty model identifier.", param_hint="--model"
        )
    pricing = config.model_pricing.get(model)
    if config.cost_budget_usd is not None and pricing is None:
        raise typer.BadParameter(
            "Set model_pricing for this model in config.toml before using it with cost_budget_usd.",
            param_hint="--model",
        )
    return config.model_copy(
        update={
            **{
                key: getattr(pricing, key, None)
                for key in (
                    "cached_input_usd_per_million",
                    "cache_write_usd_per_million",
                    "pricing_source",
                    "pricing_updated_at",
                )
            },
            "model": model,
            "input_usd_per_million": pricing.input_usd_per_million if pricing else None,
            "output_usd_per_million": pricing.output_usd_per_million
            if pricing
            else None,
        }
    )


@app.command()
def scan(
    target: str,
    ref: str | None = None,
    level: ScanLevel = ScanLevel.standard,
    ai: bool = typer.Option(
        False,
        "--ai",
        help="Enable experimental AI Review for this scan using the authorized provider and budget.",
    ),
    no_ai: bool = typer.Option(
        False,
        "--no-ai",
        help="Run a static scan (the default). Mutually exclusive with --ai.",
    ),
    model: str | None = typer.Option(
        None,
        "--model",
        help="Override the model for this --ai scan at the configured endpoint.",
    ),
    offline: bool = typer.Option(
        False, help="Scan local source without network access. Incompatible with --ai."
    ),
    independent: bool = typer.Option(
        False,
        "--independent",
        help="Add bounded security property checks to --ai or local --preview-ai.",
    ),
    preview_ai: bool = typer.Option(
        False, help="Preview redacted evidence locally without contacting a model."
    ),
    codeql: bool = typer.Option(
        False,
        "--codeql/--no-codeql",
        help="Run the local CodeQL JS/TS bundle on snapshot source.",
    ),
    codeql_sarif: Annotated[
        Path | None,
        typer.Option(
            help="Import a local CodeQL SARIF 2.1.0 report against the acquired snapshot."
        ),
    ] = None,
    strict_exit: bool = typer.Option(
        False,
        "--strict-exit",
        help="Exit 0 for PASS, 1 for findings, 2 for incomplete coverage and 3 for error.",
    ),
    official_scanners: bool = typer.Option(
        False,
        help="Run pinned scanners. Trusted config controls scanner_parallelism (default 1) and scanner_timeouts (1–180 seconds).",
    ),
    progress: bool = False,
    format: Format = Format.terminal,
    output: Path | None = None,
) -> None:
    """Inspect source without installing or running the target."""
    if codeql and codeql_sarif is not None:
        raise typer.BadParameter("--codeql and --codeql-sarif cannot be used together.")
    if independent and not (ai or preview_ai):
        raise typer.BadParameter("--independent requires --ai or local --preview-ai.")
    if independent and level == ScanLevel.quick:
        raise typer.BadParameter("--independent requires --level standard or deep.")
    if ai and no_ai:
        raise typer.BadParameter("--ai and --no-ai cannot be used together.")
    if model is not None and not ai:
        raise typer.BadParameter("--model requires --ai.")
    if ai and offline:
        raise typer.BadParameter("--ai and --offline cannot be used together.")
    if ai and level == ScanLevel.quick:
        raise typer.BadParameter("--ai requires --level standard or deep.")
    try:
        if output:
            fmt = "json" if format == Format.terminal else format.value
            if not output.suffix or output.is_dir():
                output.mkdir(mode=0o700, parents=True, exist_ok=True)
                output = output / ("report." + {"markdown": "md"}.get(fmt, fmt))
            if os.path.lexists(output):
                raise FileExistsError
        separate_state(target)
        try:
            c = load()
        except ValidationError:
            if ai:
                raise typer.BadParameter(
                    "Invalid config.toml. Check provider, endpoint, model and budget. Use 'repoaudit config init' to create a configuration."
                ) from None
            raise
        if official_scanners:
            c = official_config(c)
        if ai:
            c = review_config(c, model)
        if ai and not preview_ai:
            if (
                c.provider == "openai"
                and urlsplit(c.endpoint).hostname == "api.openai.com"
                and not os.environ.get("OPENAI_API_KEY")
            ):
                raise typer.BadParameter(
                    "Set OPENAI_API_KEY in the environment for the official OpenAI provider."
                )
            typer.echo(
                f"Authorized semantic endpoint {c.endpoint}. Up to {c.candidates} tasks, {c.max_requests} attempts including expansions (up to 12 citations per packet).",
                err=True,
            )
        with deadline():
            r = asyncio.run(
                audit(
                    target,
                    ref,
                    level.value,
                    offline,
                    not ai,
                    c,
                    preview_ai,
                    (lambda stage: typer.echo(stage, err=True)) if progress else None,
                    codeql_sarif=codeql_sarif,
                    codeql=codeql,
                    independent=independent,
                )
            )
        if progress:
            typer.echo("[5/5] Generating report", err=True)
        if output:
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(render(r, fmt) + "\n")
        if format == Format.terminal:
            terminal(r)
            if preview_ai:
                for task in r.semantic_reviews:
                    if "preview" in task:
                        typer.echo(
                            json.dumps(
                                {
                                    "endpoint": task["endpoint"],
                                    "preview": json.loads(task["preview"]),
                                },
                                indent=2,
                            )
                        )
                if expansions := r.metadata.get("ai_preview_expansions"):
                    typer.echo(
                        json.dumps({"conditional_expansions": expansions}, indent=2)
                    )
        elif not output:
            typer.echo(render(r, format.value))
        storage.record(r)
        if strict_exit:
            coverage = r.metadata.get("scanner_coverage")
            semgrep = coverage.get("semgrep", {}) if isinstance(coverage, dict) else {}
            if semgrep.get("analysis_status") in {
                "SCAN_FAILED",
                "PARTIAL_ANALYSIS",
                "TIMEOUT",
            }:
                typer.echo(
                    f"Semgrep {semgrep['analysis_status']} · parse regions {len(semgrep.get('parse_regions', []))} · see metadata.scanner_coverage.semgrep",
                    err=True,
                )
            raise typer.Exit(
                {"PASS": 0, "FINDINGS_DETECTED": 1, "INCOMPLETE": 2, "ERROR": 3}[
                    r.scan_outcome
                ]
            )
        if codeql or codeql_sarif is not None:
            if r.status in {"HIGH_RISK", "REVIEW_REQUIRED"}:
                raise typer.Exit(1)
            if r.status != "NO_SIGNIFICANT_FINDINGS":
                raise typer.Exit(2)
    except AcquisitionError as exc:
        typer.echo(
            "Acquisition failed\n" + json.dumps(exc.record(), ensure_ascii=True),
            err=True,
        )
        raise typer.Exit(3 if strict_exit else 2) from None
    except FileExistsError:
        typer.echo(
            "Output file already exists. Choose a different output path.", err=True
        )
        raise typer.Exit(3 if strict_exit else 2) from None
    except (
        AuditDeadlineExceeded,
        ValidationError,
        ValueError,
        OSError,
        httpx.HTTPError,
        sqlite3.Error,
        zipfile.BadZipFile,
        RecursionError,
    ) as exc:
        # Parser or transport exceptions may contain secrets from untrusted input.
        typer.echo(
            f"Audit failed ({type(exc).__name__}). Check target, limits, configuration and output path.",
            err=True,
        )
        raise typer.Exit(3 if strict_exit else 2) from None


@app.command()
def diff(old: Path, new: Path) -> None:
    try:
        result = compare(
            Report.model_validate_json(old.read_bytes()),
            Report.model_validate_json(new.read_bytes()),
        )
    except (ValueError, OSError):
        raise typer.BadParameter(
            "expected valid reports for the same repository"
        ) from None
    typer.echo(json.dumps(result, indent=2))


@app.command()
def history() -> None:
    typer.echo(json.dumps(storage.history(), indent=2))


@app.command()
def doctor(official_scanners: bool = False) -> None:
    """List available tools and which isolated adapters are configured."""
    typer.echo(f"RepoAudit: {version('repoaudit')}")
    try:
        c = load()
    except (OSError, ValueError):
        raise typer.BadParameter("invalid private configuration") from None
    from .acquisition import external_tool
    from .scanners import preflight

    console = Console(markup=False, highlight=False)
    docker = external_tool(shutil.which("docker"), str(Path.cwd()))
    console.print("Docker CLI:", docker or "NOT_INSTALLED")
    if official_scanners:
        c = official_config(c)

    async def inspect_all() -> list[tuple[str, str]]:
        return list(
            await asyncio.gather(*(preflight(c, a.name, docker) for a in ADAPTERS))
        )

    typer.echo(
        "Scanner      Host PATH   Configured Enabled Status                Reason / action"
    )
    for a, (status, reason) in zip(ADAPTERS, asyncio.run(inspect_all()), strict=True):
        host = "Yes" if shutil.which(a.name) else "No"
        configured = a.name in c.scanner_images
        enabled = configured and a.name not in c.disabled_scanners
        typer.echo(
            f"{a.name:<13}{host:<12}{'Yes' if configured else 'No':<11}{'Yes' if enabled else 'No':<8}{status:<22}{reason}"
        )
    typer.echo(
        "Host PATH is informational only. AVAILABLE covers local prerequisites. Database freshness and execution are separate checks."
    )
    console.print(
        f"Semantic provider={c.provider}, authorized={c.allow_send}, endpoint={c.endpoint or 'none'}"
    )


@config_app.command("init")
def config_init() -> None:
    root = private_state()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / "config.toml"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise typer.BadParameter("config.toml already exists") from None
    with os.fdopen(fd, "w") as f:
        f.write(
            'provider = "disabled"\napi_type = "auto"\nallow_send = false\nmodel = ""\nendpoint = ""\ncandidates = 8\ntoken_budget = 16000\nconcurrency = 2\ntimeout = 45\nscanner_parallelism = 1\nscanner_timeouts = { gitleaks = 180, scorecard = 90 }\ndisabled_scanners = []\n# For estimated costs, configure verified per-million input/output rates,\n# cached_input_usd_per_million, cache_write_usd_per_million (if used),\n# pricing_source (public HTTPS URL) and pricing_updated_at (YYYY-MM-DD).\n\n[scanner_images]\n# Set digest-pinned local scanner images here.\n'
        )
    typer.echo(str(path))


@app.command("verify-release")
def release(
    asset: Path,
    sha256: str = typer.Option(...),
    bundle: Path | None = None,
    trust_root: Path | None = None,
    signer: str | None = None,
    issuer: str | None = None,
    repository: str | None = None,
    workflow: str | None = None,
    commit: str | None = None,
) -> None:
    """Verify a local asset and optional Sigstore bundle against explicit expectations."""
    from .integrity import verify_release

    try:
        result = asyncio.run(
            verify_release(
                asset,
                sha256,
                bundle,
                trust_root,
                signer,
                issuer,
                repository,
                workflow,
                commit,
            )
        )
    except (ValueError, OSError):
        raise typer.BadParameter("invalid verification input or trust policy") from None
    typer.echo(result.model_dump_json(indent=2))
    if (
        result.checksum != "CHECKSUM_VERIFIED"
        or bundle is not None
        and result.signature != "SIGNATURE_VERIFIED"
    ):
        raise typer.Exit(1)
