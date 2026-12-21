"""Explicit networked preparation in the trusted RepoAudit checkout. Accepts no target."""

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote

import httpx

from repoaudit.config import private_state
from repoaudit.docker_host import docker_host
from repoaudit.scanners import CATALOG

ECOSYSTEMS = ("crates.io", "npm", "PyPI", "GitHub Actions", "Go")


def osv_database(root: Path) -> None:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = {}
    with httpx.Client(trust_env=False, timeout=60) as client:
        for eco in ECOSYSTEMS:
            url = (
                "https://osv-vulnerabilities.storage.googleapis.com/"
                + quote(eco)
                + "/all.zip"
            )
            head = client.head(url)
            head.raise_for_status()
            generation = head.headers["x-goog-generation"]
            folder = root / "osv-scalibr" / eco
            folder.mkdir(parents=True, exist_ok=True)
            with (
                client.stream(
                    "GET",
                    url,
                    params={"generation": generation},
                    headers={"Accept-Encoding": "identity"},
                ) as response,
                tempfile.NamedTemporaryFile(dir=folder, delete=False) as f,
            ):
                tmp = Path(f.name)
                try:
                    response.raise_for_status()
                    digest = hashlib.sha256()
                    md5 = hashlib.md5(usedforsecurity=False)
                    for chunk in response.iter_raw(1 << 20):
                        if f.tell() + len(chunk) > 512 << 20:
                            raise ValueError("OSV archive exceeds preparation limit")
                        digest.update(chunk)
                        md5.update(chunk)
                        f.write(chunk)
                    if (
                        "md5=" + base64.b64encode(md5.digest()).decode()
                        not in response.headers["x-goog-hash"]
                    ):
                        raise ValueError("OSV download checksum mismatch")
                    manifest[eco] = {
                        "generation": generation,
                        "updated_at": response.headers["last-modified"],
                        "sha256": digest.hexdigest(),
                    }
                    f.flush()
                    tmp.chmod(0o444)
                    tmp.replace(folder / "all.zip")
                    print(eco, manifest[eco], flush=True)
                finally:
                    tmp.unlink(missing_ok=True)
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2))


def prepare(images: bool, trivy: bool, osv: bool) -> None:
    root = private_state() / "databases"
    with tempfile.TemporaryDirectory() as config:
        docker = [
            shutil.which("docker") or "/usr/bin/docker",
            docker_host(),
            "--config",
            config,
        ]
        if images:
            for entry in CATALOG.values():
                subprocess.run(
                    [*docker, "pull", entry["image"]], check=True, timeout=600
                )
        if trivy:
            db = CATALOG["trivy"]["database"]
            target = root / db.split(":")[-1]
            if not (target / "db/trivy.db").is_file():
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    cache = Path(tmp) / "cache"
                    cache.mkdir()
                    cache.chmod(0o777)
                    subprocess.run(
                        [
                            *docker,
                            "run",
                            "--rm",
                            "--pull=never",
                            "--read-only",
                            "--user=65532:65532",
                            "--cap-drop=ALL",
                            "--security-opt=no-new-privileges",
                            "--cpus=1",
                            "--memory=1g",
                            "--pids-limit=64",
                            "-e",
                            "TMPDIR=/cache",
                            "-v",
                            f"{cache}:/cache",
                            CATALOG["trivy"]["image"],
                            "image",
                            "--download-db-only",
                            "--db-repository",
                            db,
                            "--cache-dir",
                            "/cache",
                        ],
                        check=True,
                        timeout=600,
                    )
                    cache.chmod(0o700)
                    os.rename(cache, target)
        if osv:
            osv_database(root / "osv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("images", "trivy", "osv"):
        parser.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    prepare(args.images, args.trivy, args.osv)
