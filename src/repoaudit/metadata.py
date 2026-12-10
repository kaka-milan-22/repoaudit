"""Bounded public GitHub metadata, with explicit sampling windows."""

import json
from typing import Any
from urllib.parse import quote

import httpx

from .acquisition import SHA, Snapshot
from .github_http import AcquisitionError, bounded


def github_metadata(
    client: httpx.Client, api: str, snap: Snapshot, ref: str | None, token: str = ""
) -> None:
    errors: list[dict[str, object]] = []

    def get(path: str, expected: type = dict) -> Any:
        try:
            value = json.loads(
                bounded(
                    client,
                    api + path,
                    512 << 10,
                    snap.deadline,
                    stage="FETCH_METADATA",
                    token=token,
                )
            )
            if not isinstance(value, expected):
                raise TypeError
            return value
        except AcquisitionError as exc:
            errors.append(exc.record())
        except (ValueError, TypeError, RecursionError):
            errors.append(
                {
                    "stage": "FETCH_METADATA",
                    "reason": "INVALID_RESPONSE",
                    "resource": path.split("/")[1].split("?")[0]
                    if path
                    else "repository",
                }
            )
        return None

    meta = get("")
    if isinstance(meta, dict):
        for key in ("created_at", "pushed_at", "archived", "default_branch"):
            snap.metadata[key] = meta.get(key, "Unknown")
    info = get("/git/commits/" + snap.commit)
    if isinstance(info, dict):
        snap.metadata["signed_commit"] = (
            info["verification"] if isinstance(info.get("verification"), dict) else {}
        ).get("reason", "Unknown")
    sample = get("/commits?per_page=20&sha=" + snap.commit, list)
    if isinstance(sample, list) and not all(
        isinstance(x, dict)
        and isinstance(x.get("sha"), str)
        and isinstance(x.get("commit"), dict)
        and isinstance(x["commit"].get("committer"), dict)
        and isinstance(x["commit"]["committer"].get("date"), str)
        and (
            x.get("author") is None
            or isinstance(x["author"], dict)
            and isinstance(x["author"].get("login"), str)
        )
        for x in sample
    ):
        errors.append(
            {
                "stage": "FETCH_METADATA",
                "resource": "commits",
                "reason": "INVALID_RESPONSE",
            }
        )
        sample = None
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
    releases = get("/releases?per_page=5", list)
    if isinstance(releases, list):
        snap.metadata["release_history"] = [
            {"tag": x.get("tag_name"), "published_at": x.get("published_at")}
            for x in releases
            if isinstance(x, dict)
        ]
    branch = snap.metadata.get("default_branch")
    if isinstance(branch, str) and branch != "Unknown":
        data = get("/branches/" + quote(branch, safe=""))
        if isinstance(data, dict):
            snap.metadata["branch_protection"] = data.get("protected", "Unknown")
    if ref and not SHA.fullmatch(ref):
        tag = get("/git/ref/tags/" + quote(ref, safe=""))
        if (
            isinstance(tag, dict)
            and isinstance(tag.get("object"), dict)
            and tag["object"].get("type") == "tag"
        ):
            sha = tag["object"].get("sha")
            if isinstance(sha, str) and SHA.fullmatch(sha):
                obj = get("/git/tags/" + sha)
                if isinstance(obj, dict) and isinstance(obj.get("verification"), dict):
                    snap.metadata["signed_tag"] = obj.get("verification", {}).get(
                        "reason", "Unknown"
                    )

    if errors:
        snap.metadata["http_failures"] = errors
