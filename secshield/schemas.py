from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Verdict = Literal["PASS", "FAIL", "NOT VERIFIED"]
OverallStatus = Literal["PASS", "REVIEW_REQUIRED", "BLOCKED"]
ScannerHealth = Literal["ok", "failed", "timeout", "skipped"]

SEVERITY_RANK: dict[Severity, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


class ScannerRun(BaseModel):
    """Execution health for one scanner tool (supports graceful degradation)."""

    tool: str
    status: ScannerHealth
    duration_ms: int = Field(ge=0, default=0)
    findings_count: int = Field(ge=0, default=0)
    error: str | None = None


class ControlResult(BaseModel):
    """Single security control verdict inside a detected feature."""

    name: str
    verdict: Verdict
    evidence_source: str | None = None
    reason: str = ""


class BlueprintFeature(BaseModel):
    """Detected app feature (e.g., Auth, Admin, Payment) and its controls."""

    feature: str
    detected_files: list[str] = Field(default_factory=list)
    controls: list[ControlResult] = Field(default_factory=list)


class Finding(BaseModel):
    """Unified, deduplicated, secret-redacted security finding."""

    id: str  # e.g. "SECSHIELD-001"
    fingerprint: str  # stable sha256 (path + category + rule_id + snippet/secret hash)
    tool: str  # primary tool (e.g. "semgrep")
    source_tools: list[str] = Field(default_factory=list)  # all tools that reported it
    rule_id: str
    severity: Severity
    category: str
    title: str
    file: str  # always POSIX repo-relative path, e.g. "src/api/admin.ts"
    line: int = Field(ge=0, default=0)
    evidence: str = ""  # ALWAYS redacted & length-capped before storing
    why_it_matters: str = ""
    remediation_prompt: str = ""


class Summary(BaseModel):
    """High-level gate summary for PR comment & Check Run."""

    status: OverallStatus
    passed: int = Field(ge=0, default=0)
    failed: int = Field(ge=0, default=0)
    not_verified: int = Field(ge=0, default=0)
    critical: int = Field(ge=0, default=0)
    high: int = Field(ge=0, default=0)
    medium: int = Field(ge=0, default=0)
    low: int = Field(ge=0, default=0)


class SecShieldReport(BaseModel):
    """Root unified JSON output for a single SecShield run."""

    run_id: str
    commit_sha: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: Summary
    scanners: list[ScannerRun] = Field(default_factory=list)
    blueprint: list[BlueprintFeature] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
