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
