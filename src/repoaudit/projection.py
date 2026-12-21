"""A shared, read-only input manifest and per-tool observations about its files."""

from collections import Counter, defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unicodedata import normalize

from .acquisition import excluded, safe_path
from .models import Check

# Match control paths at any depth. Never exclude arbitrary source files whose
# basenames happen to start with a tool's name.
_TOOLS = ("semgrep", "trivy", "syft", "gitleaks", "osv-scanner", "scorecard")
_POLICY_DIRS = {"." + name for name in _TOOLS}
_POLICY_FILES = {
    f"{prefix}{stem}.{suffix}"
    for prefix in ("", ".")
    for stem in (*_TOOLS, "trivy-secret", "trivy-license")
    for suffix in ("yaml", "yml", "toml", "json")
} | {
    ".semgrepignore",
    ".trivyignore",
    ".trivyignore.yaml",
    ".trivyignore.yml",
    ".gitleaksignore",
    ".gitignore",
    ".ignore",
}

_LIMITS = {
    "semgrep": "Paths and matches cover selected rules. Unlisted inputs have unknown coverage.",
    "gitleaks": "Only locations of reported matches are observable. Other file coverage is unknown.",
    "trivy": "Reported manifest targets only. Dependency completeness is unknown.",
    "osv-scanner": "Reported package sources only. Dependency completeness is unknown.",
    "syft": "Artifact locations only. Package inventory completeness is unknown.",
    "scorecard": "Local Pinned-Dependencies check only. No complete file receipt.",
}
_STATES = (
    "ANALYZED",
    "SKIPPED",
    "EXCLUDED",
    "UNSUPPORTED",
    "FAILED",
    "TIMEOUT",
    "NOT_APPLICABLE",
    "UNKNOWN",
)


def _exclusion(name: str) -> str | None:
    if not safe_path(name):
        raise ValueError("unsafe scanner projection path")
    parts = tuple(normalize("NFKC", name).casefold().split("/"))
    if excluded(parts):
        return "private path or repository internals"
    if any(part in _POLICY_DIRS for part in parts):
        return "scanner policy directory"
    # A scanner-named GitHub Actions workflow is CI input. It is never resolved
    # as a root-level scanner policy and must remain visible to Scorecard.
    workflow = (
        len(parts) == 3
        and parts[:2] == (".github", "workflows")
        and not parts[-1].startswith(".")
        and parts[-1].endswith((".yml", ".yaml"))
    )
    if not workflow and parts[-1] in _POLICY_FILES:
        return "scanner configuration or ignore file"
    return None


class Projection:
    def __init__(self, files: Mapping[str, str]) -> None:
        self.index: dict[str, int] = {}
        self.excluded: dict[str, str] = {}
        for name in sorted(files):
            reason = _exclusion(name)
            if reason:
                self.excluded[name] = reason
            else:
                self.index[name] = len(self.index)

    def manifest(self) -> dict[str, object]:
        return {"files": list(self.index), "excluded": self.excluded}

    def stage(self, root: Path, files: Mapping[str, str]) -> None:
        for name in self.index:
            dest = root / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            with dest.open("x", encoding="utf8") as output:
                output.write(files[name])


def _skip(reason: object) -> tuple[str, str]:
    # Scanner diagnostics may quote user-controlled source or secret material.
    if reason in ("unsupported_extension", "unsupported_language", "unknown_extension"):
        return "UNSUPPORTED", "unsupported input reported by scanner"
    if reason in ("wrong_language", "language_mismatch", "no_applicable_rules"):
        return "NOT_APPLICABLE", "no applicable language or rule reported"
    if reason in ("analysis_failed_parser_or_internal_error", "parse_error"):
        return "FAILED", "parser or internal error"
    if reason in ("timeout", "timeout_threshold", "analysis_failed_timeout"):
        return "TIMEOUT", "file timeout reported by scanner"
    if reason in (
        "semgrepignore_patterns_match",
        "gitignore_patterns_match",
        "exclude_flags_match",
    ):
        return "SKIPPED", "scanner ignore filter"
    if reason in (
        "too_big",
        "too_many_matches",
        "exceeded_size_limit",
        "max_target_bytes",
    ):
        return "SKIPPED", "scanner resource limit"
    return "SKIPPED", "scanner reported a skip"


class FileCoverage:
    """Compress equal observations using indices in the one shared manifest."""

    def __init__(self, projection: Projection) -> None:
        self.projection = projection
        self.submitted = False
        self.confirmed = False
        self.observed: dict[int, tuple[str, str]] = {}
        self.unmapped = 0
        self.diagnostics: list[dict[str, object]] = []
        self.omitted_diagnostics = 0
        self.parse_regions: list[dict[str, int]] = []
        self.omitted_regions = 0

    def _mark(self, path: str, status: str, reason: str) -> None:
        name = path.removeprefix("/scan/").removeprefix("./")
        if name not in self.projection.index:
            # Some adapters can name sub-objects such as packages inside archives.
            # Unknown paths cannot count as input evidence or enter the report.
            self.unmapped += 1
            return
        self.observed[self.projection.index[name]] = status, reason

    def observe(self, scanner: str, obj: Any, matches: set[str]) -> None:
        for path in matches:
            self._mark(path, "ANALYZED", "reported match")
        if isinstance(obj, dict) and obj.get("version") == "2.1.0":
            return  # SARIF location evidence only
        if scanner == "semgrep":
            paths = obj.get("paths", {})
            scanned, skipped = paths.get("scanned", []), paths.get("skipped", [])
            if not isinstance(scanned, list) or not isinstance(skipped, list):
                raise ValueError("invalid scanner path list")
            for path in scanned:
                self._mark(path, "ANALYZED", "scanner reported scanned path")
            # Some partially parsed files occur in both arrays.
            for skip in skipped:
                self._mark(skip["path"], *_skip(skip.get("reason")))
            for issue in obj["errors"]:
                kind = issue.get("type")
                if isinstance(kind, list) and kind:
                    kind = kind[0]
                if kind not in (
                    "Timeout",
                    "PartialParsing",
                    "Syntax error",
                    "ParseError",
                    "LexicalError",
                ):
                    kind = "Other"
                path = issue.get("path") or ""
                index = self.projection.index.get(
                    path.removeprefix("/scan/").removeprefix("./")
                )
                if len(self.diagnostics) < 256:
                    row: dict[str, object] = {"type": kind, "file_index": index}
                    span = issue
                    details = issue.get("type")
                    if (
                        kind == "PartialParsing"
                        and isinstance(details, list)
                        and len(details) == 2
                        and isinstance(details[1], list)
                        and details[1]
                        and isinstance(details[1][0], dict)
                    ):
                        row["region_count"] = len(details[1])
                        spans = details[1]
                        self.omitted_regions += len(spans)
                        if index is not None:
                            for region in spans[: 512 - len(self.parse_regions)]:
                                if (
                                    not isinstance(region, dict)
                                    or region.get("path", path) != path
                                ):
                                    continue
                                coords = {
                                    end + "_" + key: region[end].get(key)
                                    for end in ("start", "end")
                                    if isinstance(region.get(end), dict)
                                    for key in ("line", "col")
                                }
                                if len(coords) != 4 or not all(
                                    type(v) is int and 0 < v <= 2**31 - 1
                                    for v in coords.values()
                                ):
                                    continue
                                if (coords["end_line"], coords["end_col"]) < (
                                    coords["start_line"],
                                    coords["start_col"],
                                ):
                                    continue
                                self.parse_regions.append(
                                    {"file_index": index, **coords}
                                )
                                self.omitted_regions -= 1
                        first = details[1][0]
                        if first.get("path", path) == path:
                            span = first
                    for end in ("start", "end"):
                        loc = span.get(end, issue.get(end))
                        if isinstance(loc, dict):
                            line = loc.get("line")
                            if type(line) is int and 0 < line <= 2**31 - 1:
                                row[end + "_line"] = line
                    self.diagnostics.append(row)
                else:
                    self.omitted_diagnostics += 1
                if path:
                    if kind == "Timeout":
                        self._mark(path, "TIMEOUT", "file timeout reported by scanner")
                    elif kind == "PartialParsing":
                        self._mark(path, "FAILED", "scanner reported partial parsing")
                    else:
                        self._mark(path, "FAILED", "scanner reported analysis error")
        elif scanner == "trivy":
            for target in obj["Results"]:
                self._mark(target["Target"], "ANALYZED", "reported manifest target")
        elif scanner == "osv-scanner":
            for result in obj["results"]:
                self._mark(
                    result["source"]["path"], "ANALYZED", "reported package source"
                )
        elif scanner == "syft":
            for artifact in obj["artifacts"]:
                for location in artifact.get("locations", []):
                    # Syft roots its paths at the projected directory.
                    self._mark(
                        location["path"].removeprefix("/"),
                        "ANALYZED",
                        "reported artifact location",
                    )

    def receipt(self, check: Check) -> dict[str, object]:
        default = check.outcome
        reason = check.failure_reason or check.execution_status or check.detail
        if self.confirmed and check.status != "SKIPPED":
            default = "UNKNOWN"
            reason = "no per-file observation"
        elif check.individual_checks and all(
            row["status"] == "NOT_APPLICABLE" for row in check.individual_checks
        ):
            default, reason = "NOT_APPLICABLE", "no applicable checks"
        elif check.individual_checks and check.status == "SKIPPED":
            reason = "inconclusive check"
        # If protocol validation failed, no tentative observation is usable.
        observed = self.observed if self.confirmed else {}
        counts = Counter(dict.fromkeys(_STATES, 0))
        counts["EXCLUDED"] = len(self.projection.excluded)
        counts[default] = len(self.projection.index) - len(observed)
        groups: dict[tuple[str, str], list[int]] = defaultdict(list)
        for index, disposition in sorted(observed.items()):
            counts[disposition[0]] += 1
            groups[disposition].append(index)
        statuses = [key for key, value in counts.items() if value]
        if check.status == "FAILED":
            status = check.outcome
        elif check.status in {"SKIPPED", "NOT_AVAILABLE"}:
            status = default
        elif counts["UNKNOWN"] or self.unmapped:
            status = "UNKNOWN"
        elif not statuses:
            status = "NOT_APPLICABLE"
        else:
            status = statuses[0] if len(statuses) == 1 else "PARTIAL"
        return {
            "input": "scanner_projection.files" if self.submitted else None,
            "delivery": "CONFIRMED"
            if self.confirmed
            else "UNKNOWN"
            if self.submitted
            else "NOT_SENT",
            "status": status,
            "counts": dict(counts),
            "default_status": default,
            "default_reason": reason,
            "dispositions": [
                {"status": state, "reason": note, "indices": indices}
                for (state, note), indices in sorted(groups.items())
            ],
            "diagnostics": self.diagnostics if self.confirmed else [],
            "parse_regions": self.parse_regions if self.confirmed else [],
            "omitted_or_invalid_regions": self.omitted_regions,
            "omitted_diagnostics": self.omitted_diagnostics,
            "unmapped_observations": self.unmapped,
            "limitation": _LIMITS[check.name],
        }
