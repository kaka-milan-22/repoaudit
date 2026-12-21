from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, computed_field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Confidence = Literal["CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNVERIFIED"]
Category = Literal[
    "Credential Theft",
    "Data Exfiltration",
    "Backdoor",
    "Remote Code Execution",
    "Persistence",
    "Supply Chain",
    "Cryptography",
    "Access Control",
    "Privacy",
    "Known Vulnerability",
    "Scanner Finding",
]
Level = Literal["quick", "standard", "deep"]


class Evidence(BaseModel):
    file: str
    line: int = Field(ge=1)
    column: int | None = Field(default=None, ge=1)
    digest: str
    indicator: str


class Advisory(BaseModel):
    ecosystem: str = ""
    purl: str = ""
    canonical_package: str = ""
    normalized_version: str = ""
    canonical_purl: str = ""
    affected_imports: list[dict[str, object]] = []
    fixed_versions: list[str] = []
    provenance: dict[str, object] = {}
    evidence: Evidence | None = None
    scanner: str
    id: str
    package: str
    version: str
    aliases: list[str] = []
    native_severity: str
    severity: Severity


class Finding(BaseModel):
    id: str
    severity: Severity
    confidence: Confidence
    category: Category
    title: str
    evidence: Evidence
    recommendation: str
    verified: bool = False
    supporting_evidence: list[Evidence] = []
    verification: str | None = None
    weaknesses: list[str] = []
    analysis_limit: str = ""
    advisories: list[Advisory] = []
    secret_classification: str | None = None
    classification_basis: str = ""
    scanner_evidence: list[dict[str, object]] = []
    effective_exposure: dict[str, object] = {}
    flow_indices: list[int] = []
    detection_method: str = "UNKNOWN"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        from .evidence_index import fingerprint

        return fingerprint(self)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def scanner(self) -> str:
        return self.id.partition("/")[0] if "/" in self.id else "RepoAudit"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def reachability(self) -> str:
        return str(self.effective_exposure.get("reachability", "UNKNOWN"))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def evidence_class(self) -> str:
        """Strength of the observation, independent of impact or malicious intent."""
        if self.verification in {"UNRESOLVED", "PARTIAL_PATH"}:
            return "INCOMPLETE_ANALYSIS"
        if self.verification == "STATIC_PATH_VERIFIED" and self.flow_indices:
            return "CONFIRMED_STATIC_EVIDENCE"
        if self.verification == "HEURISTIC_MATCH" or self.detection_method in {
            "STATIC_RULE",
            "UNKNOWN",
        }:
            return "HEURISTIC_MATCH"
        return "SUSPICIOUS_BEHAVIOR"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def line_range(self) -> dict[str, int]:
        return {"start": self.evidence.line, "end": self.evidence.line}

    @computed_field  # type: ignore[prop-decorator]
    @property
    def finding_class(self) -> str:
        if self.id in {"RA-FLOW", "RA-BOUNDARY"}:
            return "Sensitive Data Flow"
        if self.id.startswith(("semgrep/", "RA-WEB-", "RA-STRUCT-")):
            return "Static Analysis"
        for a in self.advisories:
            record = a.provenance.get("scanner_record")
            if isinstance(record, dict):
                details = record.get("database_specific")
                weaknesses = (
                    details.get("cwe_ids") if isinstance(details, dict) else None
                )
                if isinstance(weaknesses, list) and "CWE-506" in weaknesses:
                    return "Malicious Dependency"
                if record.get("Title") == "Embedded Malicious Code":
                    return "Malicious Dependency"
            if any(x.startswith("MAL-") for x in (a.id, *a.aliases)):
                return "Malicious Dependency"
        if self.advisories or self.category == "Known Vulnerability":
            return "Dependency Vulnerability"
        if self.secret_classification or self.id.startswith("gitleaks/"):
            return "Secret Exposure"
        if self.category in {
            "Backdoor",
            "Credential Theft",
            "Persistence",
            "Data Exfiltration",
            "Remote Code Execution",
        }:
            return "Malicious Behavior"
        if self.category in {"Access Control", "Cryptography", "Supply Chain"}:
            return "Security Misconfiguration"
        return "UNKNOWN"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def evidence_scope(self) -> str:
        parts = self.evidence.file.lower().split("/")
        if any(
            p in {"test", "tests", "__tests__", "fixtures", "testdata"} for p in parts
        ) or parts[-1].endswith("_test.go"):
            return "Test"
        if any(p in {"doc", "docs", "documentation"} for p in parts) or parts[
            -1
        ].endswith((".md", ".rst")):
            return "Documentation"
        if any(
            p in {"scripts", ".github", "build", "toolchain"} for p in parts
        ) or parts[-1] in {"makefile", "dockerfile", "build.rs"}:
            return "Build Toolchain"
        scope = self.effective_exposure.get("dependency_scope")
        if scope == ["DEVELOPMENT"] or scope == ["DEV"] or "examples" in parts:
            return "Development"
        if scope == ["BUILD_TIME"]:
            return "Build Toolchain"
        if scope == ["TEST"]:
            return "Test"
        if (
            scope == ["PRODUCTION"]
            or self.effective_exposure.get("production_inclusion") == "CONFIRMED"
        ):
            return "Runtime"
        return "UNKNOWN"


class Flow(BaseModel):
    source: Evidence
    sink: Evidence | None = None
    data_type: str
    transformations: list[str] = []
    destination: str = "Unknown"
    status: Literal["verified", "inferred", "untraceable"]
    confidence: Confidence
    lexical_only: bool = False
    authorization: str = "Unknown"
    consent: str = "Unknown"
    encryption: str = "Unknown"
    supporting_evidence: list[Evidence] = []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def verification(self) -> str:
        if self.lexical_only:
            return "HEURISTIC_MATCH"
        return {
            "verified": "STATIC_PATH_VERIFIED",
            "inferred": "PARTIAL_PATH",
            "untraceable": "UNRESOLVED",
        }[self.status]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def path(self) -> list[Evidence]:
        return [
            self.source,
            *self.supporting_evidence,
            *([self.sink] if self.sink else []),
        ]


class Coverage(BaseModel):
    status: str
    unit: str
    total: int | None = None
    analyzed: int = 0
    skipped: int = 0
    failed: int = 0
    unsupported: int | None = None
    eligible: int | None = None
    not_applicable: int | None = None
    excluded: int | None = None
    budget_exhausted: int | None = None
    raw_coverage: float | None = None
    applicable_coverage: float | None = None
    limitation: str

    @computed_field  # type: ignore[prop-decorator]
    @property
    def percentage(self) -> float | None:
        return round(self.analyzed / self.total * 100, 1) if self.total else None


class Check(BaseModel):
    failure_kind: str | None = None
    rejected_records: int = 0
    execution_status: str | None = None
    individual_checks: list[dict[str, object]] = []
    name: str
    status: Literal["PASS", "FINDINGS", "FAILED", "SKIPPED", "NOT_AVAILABLE"]
    failure_reason: str | None = None
    exit_code: int | None = None
    duration_seconds: float | None = None
    sanitized_stderr: str = ""
    suggested_remediation: str = ""
    detail: str = ""
    version: str = "Unknown"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def outcome(self) -> str:
        if self.failure_kind == "TIMEOUT":
            return "TIMEOUT"
        if self.execution_status == "NO_ELIGIBLE_SOURCE" and self.status == "SKIPPED":
            return "NOT_APPLICABLE"
        return "SKIPPED" if self.status == "NOT_AVAILABLE" else self.status

    @property
    def incomplete_execution(self) -> bool:
        return self.status == "FAILED" or (
            self.name == "CodeQL" and self.status == "NOT_AVAILABLE"
        )


class Report(BaseModel):
    repository: str
    commit_sha: str
    revision_kind: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    configuration: dict[str, object]
    metadata: dict[str, object] = {}
    checks: list[Check] = []
    findings: list[Finding] = []
    capabilities: list[Finding] = []
    endpoints: list[dict[str, str]] = []
    coverage: dict[str, Coverage] = {}
    flows: list[Flow] = []
    domains: list[str] = []
    domain_evidence: dict[str, list[Evidence]] = {}
    inventory: dict[str, int] = {}
    skipped_files: dict[str, str] = {}
    changes: dict[str, list[str]] = {}
    semantic_reviews: list[dict[str, str]] = []
    status: str = "INCOMPLETE"
    limitations: list[str] = []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def scan_outcome(self) -> str:
        completeness = self.assessment["audit_completeness"]
        if completeness == "FAILED":
            return "ERROR"
        if completeness != "COMPLETE_WITHIN_SCOPE" or self.status == "INCOMPLETE":
            return "INCOMPLETE"
        if any(f.severity != "INFO" for f in self.findings):
            return "FINDINGS_DETECTED"
        return "PASS"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def dependency_assessment(self) -> dict[str, object]:
        from .assessment import dependency_assessment

        return dependency_assessment(self)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def assessment(self) -> dict[str, str]:
        from .assessment import assess

        return assess(self)
