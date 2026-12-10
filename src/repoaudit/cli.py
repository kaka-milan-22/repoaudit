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

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console

from . import storage
from .config import load, private_state, separate_state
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


@contextmanager
def deadline() -> Iterator[None]:
    def expired(signum: int, frame: object) -> None:
        raise TimeoutError("audit time limit exceeded")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(420)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@app.command()
def scan(
    target: str,
    ref: str | None = None,
    level: ScanLevel = ScanLevel.standard,
    no_ai: bool = typer.Option(False, "--no-ai"),
    offline: bool = False,
    preview_ai: bool = False,
    official_scanners: bool = False,
    progress: bool = False,
    format: Format = Format.terminal,
    output: Path | None = None,
) -> None:
    """Inspect source without installing or running the target."""
    try:
        if output:
            fmt = "json" if format == Format.terminal else format.value
            if not output.suffix or output.is_dir():
                output.mkdir(mode=0o700, parents=True, exist_ok=True)
                output = output / ("report." + {"markdown": "md"}.get(fmt, fmt))
            if os.path.lexists(output):
                raise FileExistsError
        separate_state(target)
        c = official_config(load()) if official_scanners else load()
        if (
            c.allow_send
            and c.provider != "disabled"
            and not offline
            and not preview_ai
            and not no_ai
            and level != ScanLevel.quick
        ):
            typer.echo(
                f"Authorized semantic endpoint {c.endpoint}. Up to {c.candidates} redacted evidence packets (up to 12 citations per candidate).",
                err=True,
            )
        with deadline():
            r = asyncio.run(
                audit(
                    target,
                    ref,
                    level.value,
                    offline,
                    no_ai,
                    c,
                    preview_ai,
                    (lambda stage: typer.echo(stage, err=True)) if progress else None,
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
                typer.echo(json.dumps(r.semantic_reviews, indent=2))
        elif not output:
            typer.echo(render(r, format.value))
        storage.record(r)
    except AcquisitionError as exc:
        typer.echo(
            "Acquisition failed\n" + json.dumps(exc.record(), ensure_ascii=True),
            err=True,
        )
        raise typer.Exit(2) from None
    except FileExistsError:
        typer.echo(
            "Output file already exists. Choose a different output path.", err=True
        )
        raise typer.Exit(2) from None
    except (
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
        raise typer.Exit(2) from None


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
    console = Console(markup=False, highlight=False)
    console.print("Docker CLI:", shutil.which("docker") or "NOT_AVAILABLE")
    if official_scanners:
        import tempfile

        from .scanners import CATALOG, ERR, capture

        c = official_config(c)

        async def present(name: str, config: str) -> str:
            image = CATALOG[name]["image"]
            try:
                code, _ = await capture(
                    [
                        shutil.which("docker") or "docker",
                        "--config",
                        config,
                        "--host=unix:///var/run/docker.sock",
                        "image",
                        "inspect",
                        "--format",
                        "{{.Id}}",
                        image,
                    ],
                    6,
                )
            except (OSError, TimeoutError, ValueError):
                code = 1
            if code:
                reason = ERR.get()[0] or (
                    "DOCKER_SOCKET_UNAVAILABLE"
                    if not Path("/var/run/docker.sock").exists()
                    else "IMAGE_NOT_AVAILABLE"
                )
                return f"{name} {reason} {image}"
            return f"{name} {CATALOG[name]['version']} {'PRESENT' if code == 0 else 'NOT_AVAILABLE'} {image}"

        async def inventory() -> list[str]:
            with tempfile.TemporaryDirectory() as config:
                return list(
                    await asyncio.gather(*(present(a.name, config) for a in ADAPTERS))
                )

        db = private_state() / "databases"
        for product, locations in {
            "trivy": [
                db / CATALOG["trivy"]["database"].split(":")[-1] / "db" / n
                for n in ("trivy.db", "metadata.json")
            ],
            "osv-scanner": [
                db / "osv" / "manifest.json",
                *[
                    db / "osv" / "osv-scalibr" / eco / "all.zip"
                    for eco in ("Go", "crates.io", "npm", "PyPI", "GitHub Actions")
                ],
            ],
        }.items():
            ok = all(p.resolve() == p and p.is_file() for p in locations)
            console.print(
                product,
                "offline database PRESENT"
                if ok
                else "DATABASE_UNAVAILABLE: prepare the offline database",
            )
        console.print(
            "Scorecard uses offline local file checks. Hosted repository metadata requires separate network acquisition."
        )
        for item in asyncio.run(inventory()):
            console.print(item)
    for a in ADAPTERS:
        console.print(
            f"{a.name}: host={shutil.which(a.name) or 'NOT_AVAILABLE'} image={c.scanner_images.get(a.name, 'not configured')}"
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
            'provider = "disabled"\nallow_send = false\nmodel = ""\nendpoint = ""\ncandidates = 8\ntoken_budget = 16000\nconcurrency = 2\ntimeout = 45\ndisabled_scanners = []\n\n[scanner_images]\n# Set digest-pinned local scanner images here.\n'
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
