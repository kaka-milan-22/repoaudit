"""Import producer-reported CodeQL evidence against the acquired text snapshot."""

import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote

from .acquisition import Snapshot, safe_path
from .analysis import evidence
from .models import Check, Evidence, Finding, Report, Severity

MAX_BYTES = 16 << 20
LEVELS: dict[str, Severity] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "INFO",
}


class Invalid(ValueError):
    pass


class Unmapped(ValueError):
    pass


def obj(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Invalid("expected object")
    return value


def array(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise Invalid("expected array")
    return value


def label(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 512
        or not value.isprintable()
    ):
        raise Invalid("invalid identifier")
    return value


def number(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise Invalid("invalid position")
    return value


class Position(Evidence):
    end_line: int
    start_column: int | None
    end_column: int | None


class Run:
    def __init__(self, data: dict[str, Any], files: dict[str, str]):
        self.shared_steps = array(data.get("threadFlowLocations", []))
        self.files = files
        self.lines: dict[str, list[str]] = {}
        driver = obj(obj(data.get("tool")).get("driver"))
        if driver.get("name") != "CodeQL":
            raise Invalid("not CodeQL")
        self.version = label(
            driver.get("semanticVersion") or driver.get("version") or "Unknown"
        )
        self.rules = {
            label(obj(r).get("id")): r for r in array(driver.get("rules", []))
        }
        self.artifacts = array(data.get("artifacts", []))
        self.bases = obj(data.get("originalUriBaseIds", {}))
        self.columns = label(data.get("columnKind", "utf16CodeUnits"))

    def position(self, location: Any, role: str) -> Position:
        physical = obj(obj(location).get("physicalLocation"))
        ref = obj(physical.get("artifactLocation"))
        if "index" in ref:
            i = ref["index"]
            if type(i) is not int or not 0 <= i < len(self.artifacts):
                raise Unmapped("unknown artifact index")
            indexed = obj(obj(self.artifacts[i]).get("location"))
            if any(
                k in ref and k in indexed and ref[k] != indexed[k]
                for k in ("uri", "uriBaseId")
            ):
                raise Unmapped("conflicting artifact reference")
            ref = {**indexed, **ref}
        uri = ref.get("uri")
        if not isinstance(uri, str) or len(uri) > 4096 or any(c in uri for c in "?#"):
            raise Unmapped("unsupported artifact URI")
        if ref.get("uriBaseId") not in (None, "%SRCROOT%"):
            raise Unmapped("unknown URI base")
        if ref.get("uriBaseId") == "%SRCROOT%" and "%SRCROOT%" in self.bases:
            root = obj(self.bases["%SRCROOT%"])
            base_uri = root.get("uri")
            if (
                not isinstance(base_uri, str)
                or not base_uri.startswith("file:///")
                or "uriBaseId" in root
            ):
                raise Unmapped("unsupported source root")
        # SRCROOT is a logical snapshot root. Never open artifact URIs or follow bases.
        path = unquote(uri, errors="strict")
        path = PurePosixPath(path).as_posix()
        if not safe_path(path) or path not in self.files:
            raise Unmapped("outside snapshot or unavailable")
        region = obj(physical.get("region"))
        start = number(region.get("startLine"))
        end = number(region.get("endLine", start))
        if path not in self.lines:
            self.lines[path] = self.files[path].split("\n")
        lines = self.lines[path]
        if not start <= end <= len(lines):
            raise Unmapped("line outside snapshot")
        first = number(region["startColumn"]) if "startColumn" in region else None
        last = number(region["endColumn"]) if "endColumn" in region else None
        for line_num, col in ((start, first), (end, last)):
            if col is None:
                continue
            content = lines[line_num - 1].rstrip("\r")
            if self.columns == "utf16CodeUnits":
                width = len(content.encode("utf-16-le")) // 2
            elif self.columns == "unicodeCodePoints":
                width = len(content)
            else:
                raise Invalid("unknown column kind")
            if col > width + 1:
                raise Unmapped("column outside snapshot")
        if start == end and first and last and last < first:
            raise Invalid("reversed region")
        ev = evidence(path, start, lines[start - 1].rstrip("\r"), role)
        return Position(
            **ev.model_dump(), end_line=end, start_column=first, end_column=last
        )

    def observation(self, result: dict[str, Any]) -> tuple[Position, dict[str, Any]]:
        rule = label(result.get("ruleId") or obj(result.get("rule")).get("id"))
        descriptor = self.rules.get(rule, {})
        properties = obj(descriptor.get("properties", {}))
        level = label(
            result.get(
                "level",
                obj(descriptor.get("defaultConfiguration", {})).get("level", "warning"),
            )
        )
        if level not in LEVELS:
            raise Invalid("invalid result level")
        locations = array(result.get("locations"))
        if not locations:
            raise Unmapped("no primary location")
        sink = self.position(locations[0], "reported location")
        gaps: list[str] = []
        additional = []
        for loc in locations[1:]:
            try:
                additional.append(
                    self.position(loc, "additional location").model_dump()
                )
            except (Invalid, Unmapped, UnicodeError):
                gaps.append("unmapped additional location")
        flows = []
        for flow in array(result.get("codeFlows", [])):
            threads = []
            for thread in array(obj(flow).get("threadFlows")):
                points = array(obj(thread).get("locations"))
                steps: list[dict[str, Any]] = []
                for i, item in enumerate(points):
                    step = obj(item)
                    kinds: list[str] = []
                    try:
                        if "index" in step:
                            index = step["index"]
                            if type(index) is not int or not 0 <= index < len(
                                self.shared_steps
                            ):
                                raise Unmapped("unknown thread location")
                            step = {**obj(self.shared_steps[index]), **step}
                        kinds = [label(k) for k in array(step.get("kinds", []))]
                        point = self.position(step.get("location"), "path step")
                    except (Unmapped, Invalid, UnicodeError):
                        steps.append({"role": "unmapped", "kinds": kinds})
                        gaps.append("unmapped path step")
                        continue
                    at_sink = (
                        point.file,
                        point.line,
                        point.start_column,
                        point.end_line,
                        point.end_column,
                    ) == (
                        sink.file,
                        sink.line,
                        sink.start_column,
                        sink.end_line,
                        sink.end_column,
                    )
                    role = (
                        "sink"
                        if i == len(points) - 1 and at_sink
                        else "source"
                        if i == 0 and len(points) > 1
                        else "step"
                    )
                    steps.append(
                        {"role": role, "kinds": kinds, "evidence": point.model_dump()}
                    )
                if (
                    len(steps) < 2
                    or steps[0]["role"] != "source"
                    or steps[-1]["role"] != "sink"
                ):
                    gaps.append("incomplete thread path")
                thread_entry: dict[str, Any] = {"locations": steps}
                if "id" in thread:
                    thread_entry["id"] = label(thread["id"])
                threads.append(thread_entry)
            if not threads:
                gaps.append("empty code flow")
            flows.append({"threadFlows": threads})
        if not flows:
            gaps.append("no codeFlow")
        for key in ("problem.severity", "security-severity"):
            if key in properties and not isinstance(properties[key], (str, int, float)):
                raise Invalid("invalid rule severity")
        return sink, {
            "scanner": "CodeQL",
            "version": self.version,
            "rule_id": rule,
            "result_level": result.get("level"),
            "level": level,
            "problem_severity": properties.get("problem.severity"),
            "security_severity": properties.get("security-severity"),
            "column_kind": self.columns,
            "location": sink.model_dump(),
            "additional_locations": additional,
            "codeFlows": flows,
            "evidence_gaps": sorted(set(gaps)),
        }


def execution(run: dict[str, Any]) -> str:
    flags = [
        obj(inv).get("executionSuccessful") for inv in array(run.get("invocations", []))
    ]
    if any(v is False for v in flags):
        return "REPORTED_FAILURE"
    if any(type(v) is not bool for v in flags):
        raise Invalid("invalid invocation executionSuccessful")
    if flags:
        return "REPORTED_SUCCESS"
    return "UNKNOWN"


def import_codeql(
    path: Path, snapshot: Snapshot, report: Report, *, local_success: bool | None = None
) -> dict[str, Any]:
    """Only the supplied report is opened. All source lookups use Snapshot.files."""
    receipt: dict[str, Any] = {
        "status": "FAILED",
        "records": 0,
        "imported": 0,
        "duplicates": 0,
        "unique_findings": 0,
        "runs": [],
    }
    report.metadata["codeql_sarif"] = receipt
    seen: dict[str, Finding] = {}
    observations: dict[tuple[str, str], dict[str, Any]] = {}
    try:
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb"
        ) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise Invalid("regular file required")
            raw = stream.read(MAX_BYTES + 1)
        receipt["sha256"] = hashlib.sha256(raw).hexdigest()
        if len(raw) > MAX_BYTES:
            raise Invalid("file size limit")
        receipt["sha256"] = hashlib.sha256(raw).hexdigest()
        doc = obj(json.loads(raw))
        if doc.get("version") != "2.1.0" or not array(doc.get("runs")):
            raise Invalid("expected SARIF 2.1.0 runs")
        for i, item in enumerate(doc["runs"]):
            state: dict[str, Any] = {
                "index": i,
                "execution": "UNKNOWN",
                "rejected": 0,
                "unmapped": 0,
                "partial_locations": 0,
            }
            receipt["runs"].append(state)
            try:
                run = Run(obj(item), snapshot.files)
                state["version"] = run.version
                state["execution"] = execution(item)
                if item.get("externalPropertyFileReferences"):
                    raise Invalid("external properties unsupported")
                results = array(item.get("results", []))
            except Invalid as exc:
                state["error"] = str(exc)
                continue
            receipt["records"] += len(results)
            for j, record in enumerate(results):
                try:
                    sink, entry = run.observation(obj(record))
                except Unmapped:
                    state["unmapped"] += 1
                    continue
                except (Invalid, UnicodeError):
                    state["rejected"] += 1
                    continue
                rule = entry["rule_id"]
                if any("unmapped" in gap for gap in entry["evidence_gaps"]):
                    state["partial_locations"] += 1
                # Unresolved path references cannot establish a shared identity.
                identity = [
                    rule,
                    entry["column_kind"],
                    sink.model_dump(),
                    entry["codeFlows"],
                    entry["additional_locations"],
                ]
                if any("unmapped" in gap for gap in entry["evidence_gaps"]):
                    identity.append([record.get("codeFlows"), record.get("locations")])
                token = hashlib.sha256(
                    json.dumps(identity, sort_keys=True).encode()
                ).hexdigest()
                entry["identity"] = token
                matched = seen.get(token)
                if matched:
                    receipt["duplicates"] += 1
                else:
                    matched = Finding(
                        id="CodeQL/" + rule,
                        title="CodeQL · " + rule,
                        category="Access Control"
                        if rule == "js/xss"
                        else "Scanner Finding",
                        confidence="UNVERIFIED",
                        severity=LEVELS.get(entry["level"], "INFO"),
                        evidence=sink,
                        verification="IMPORTED",
                        recommendation="Review the reported operation and its evidence in the snapshot.",
                        analysis_limit="Locations mapped to this snapshot. Producer provenance and revision correspondence are unverified.",
                    )
                    report.findings.append(matched)
                    seen[token] = matched
                signature = (
                    token,
                    json.dumps(
                        [
                            entry[k]
                            for k in (
                                "version",
                                "result_level",
                                "level",
                                "problem_severity",
                                "security_severity",
                            )
                        ]
                    ),
                )
                if signature not in observations:
                    observations[signature] = entry
                    entry["occurrences"] = []
                    matched.scanner_evidence.append(entry)
                observations[signature]["occurrences"].append(
                    {"run_index": i, "result_index": j}
                )
                severity = LEVELS.get(entry["level"], "INFO")
                if list(LEVELS.values()).index(severity) < list(LEVELS.values()).index(
                    matched.severity
                ):
                    matched.severity = severity
                receipt["imported"] += 1
        receipt["unique_findings"] = len(seen)
        partial = any(
            s.get("error") or s["rejected"] or s["unmapped"] or s["partial_locations"]
            for s in receipt["runs"]
        )
        if partial:
            receipt["status"] = (
                "PARTIAL"
                if receipt["imported"]
                else "UNMAPPED"
                if any(s["unmapped"] for s in receipt["runs"])
                else "FAILED"
            )
        else:
            receipt["status"] = "IMPORTED" if receipt["imported"] else "EMPTY"
    except (ValueError, OSError, RecursionError) as exc:
        receipt["error"] = str(exc) if isinstance(exc, Invalid) else type(exc).__name__
    executions = [s["execution"] for s in receipt["runs"]]
    failure = None
    if local_success is False:
        failure = "ANALYSIS_FAILED"
    elif "REPORTED_FAILURE" in executions:
        failure = "REPORTED_FAILURE"
    elif receipt["status"] not in {"IMPORTED", "EMPTY"}:
        failure = (
            "SARIF_MISSING"
            if receipt.get("error") == "FileNotFoundError"
            else "INVALID_RESULT"
        )
    elif local_success is None and "UNKNOWN" in executions:
        failure = "EXECUTION_UNKNOWN"
    report.checks.append(
        Check(
            name="CodeQL SARIF import",
            status="FAILED"
            if failure
            else "FINDINGS"
            if receipt["imported"]
            else "PASS",
            failure_kind=failure,
            failure_reason=receipt.get("error")
            or next((s["error"] for s in receipt["runs"] if "error" in s), None),
            execution_status=", ".join(executions) or "UNKNOWN",
            detail=f"{receipt['status']}: {receipt['imported']} of {receipt['records']} records imported. Execution status is producer-reported.",
        )
    )
    return receipt
