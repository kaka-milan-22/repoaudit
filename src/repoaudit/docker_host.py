"""Select only a trusted local Unix socket. Ignore client contexts and DOCKER_HOST."""

import os
import stat
import sys
from pathlib import Path


def docker_host() -> str:
    default = Path("/var/run/docker.sock")
    if sys.platform == "darwin" and not os.path.lexists(default):
        local = Path.home() / ".orbstack/run/docker.sock"
        try:
            info = local.lstat()
            if (
                stat.S_ISSOCK(info.st_mode)
                and info.st_uid == os.getuid()
                and local.resolve() == local
            ):
                return f"--host=unix://{local}"
        except OSError:
            pass
    return f"--host=unix://{default}"
