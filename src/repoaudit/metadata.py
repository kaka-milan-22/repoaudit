"""Bounded public GitHub metadata, with explicit sampling windows."""

import json
from typing import Any
from urllib.parse import quote

import httpx

from .acquisition import Snapshot, bounded


def github_metadata(
    client: httpx.Client, api: str, snap: Snapshot, ref: str | None
) -> None:
    def get(path: str) -> Any:
        try:
            return json.loads(bounded(client, api + path, 512 << 10, snap.deadline))
        except (ValueError, httpx.HTTPError):
            return None

    info = get("/git/commits/" + snap.commit)
    if isinstance(info, dict):
        snap.metadata["signed_commit"] = info.get("verification", {}).get(
            "reason", "Unknown"
        )
    sample = get("/commits?per_page=20&sha=" + snap.commit)
    if isinstance(sample, list):
        snap.metadata["commit_history"] = [
            {"sha": x["sha"], "date": x["commit"]["committer"]["date"]} for x in sample
        ]
        authors = [x["author"]["login"] for x in sample if x.get("author")]
        snap.metadata["contributors"] = {
            a: authors.count(a) for a in sorted(set(authors))
        }
        snap.metadata["contributor_scope"] = (
            "GitHub-linked authors in latest 20 commits at audited revision"
        )
    releases = get("/releases?per_page=5")
    if isinstance(releases, list):
        snap.metadata["release_history"] = [
            {"tag": x.get("tag_name"), "published_at": x.get("published_at")}
            for x in releases
        ]
    branch = snap.metadata.get("default_branch")
    if isinstance(branch, str) and branch != "Unknown":
        data = get("/branches/" + quote(branch, safe=""))
        if isinstance(data, dict):
            snap.metadata["branch_protection"] = data.get("protected", "Unknown")
    if ref:
        tag = get("/git/ref/tags/" + quote(ref, safe=""))
        if isinstance(tag, dict) and tag.get("object", {}).get("type") == "tag":
            from .acquisition import SHA

            sha = tag["object"]["sha"]
            if SHA.fullmatch(sha):
                obj = get("/git/tags/" + sha)
                if isinstance(obj, dict):
                    snap.metadata["signed_tag"] = obj.get("verification", {}).get(
                        "reason", "Unknown"
                    )
