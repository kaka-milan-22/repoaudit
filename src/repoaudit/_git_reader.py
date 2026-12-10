"""Trusted child entry point applying limits before starting the system Git reader."""

import os
import resource
import sys
from pathlib import Path


def git_limits() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    if sys.platform == "linux":
        # A kernel-enforced container memory ceiling also works with emulators
        # which reserve a large virtual address range before exec.
        limit = 512 << 20
        try:
            cgroup_limit = int(Path("/sys/fs/cgroup/memory.max").read_text().strip())
        except (OSError, ValueError):
            cgroup_limit = 0
        if not 0 < cgroup_limit <= limit:
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


if __name__ == "__main__":
    git_limits()
    os.execv("/usr/bin/git", ["git", *sys.argv[1:]])
