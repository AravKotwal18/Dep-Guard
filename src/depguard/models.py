"""Typed domain models for DepGuard scan findings and results."""

from __future__ import annotations

from dataclasses import dataclass, field

from depguard.config import Severity


@dataclass(frozen=True)
class SourceFinding:
    """A secret or weak-cryptography finding discovered in source code."""

    rule_id: str
    category: str  # "secret" | "weak_crypto"
    severity: Severity
    confidence: str  # "high" | "medium" | "low"
    file_path: str
    line_number: int
    evidence: str  # Always redacted for secret rules
    description: str

    def dedup_key(self) -> tuple[str, str, int, str]:
        return (self.rule_id, self.file_path, self.line_number, self.evidence)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "description": self.description,
        }


@dataclass(frozen=True)
class DependencySpec:
    """A parsed package dependency extracted from a manifest or lock file."""

    name: str
    version: str
    ecosystem: str  # "PyPI" | "npm"
    source_file: str


@dataclass(frozen=True)
class VulnerabilityFinding:
    """A vulnerability advisory returned by OSV.dev for a pinned dependency."""

    package_name: str
    installed_version: str
    ecosystem: str
    source_file: str
    vuln_id: str
    summary: str
    severity: Severity
    severity_source: str  # e.g. "osv_database_specific", "cvss", "unavailable"
    affected_ranges: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    def dedup_key(self) -> tuple[str, str, str, str]:
        return (self.ecosystem, self.package_name.lower(), self.installed_version, self.vuln_id)

    def to_dict(self) -> dict[str, object]:
        return {
            "package_name": self.package_name,
            "installed_version": self.installed_version,
            "ecosystem": self.ecosystem,
            "source_file": self.source_file,
            "vuln_id": self.vuln_id,
            "summary": self.summary,
            "severity": self.severity.value,
            "severity_source": self.severity_source,
            "affected_ranges": list(self.affected_ranges),
            "references": list(self.references),
        }


@dataclass
class ScanReport:
    """Aggregated output from a DepGuard scan."""

    target_path: str
    scanned_files: int = 0
    dependencies_checked: int = 0
    source_findings: list[SourceFinding] = field(default_factory=list)
    vulnerability_findings: list[VulnerabilityFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    generated_at_utc: str = ""

    @property
    def secret_findings(self) -> list[SourceFinding]:
        return [f for f in self.source_findings if f.category == "secret"]

    @property
    def weak_crypto_findings(self) -> list[SourceFinding]:
        return [f for f in self.source_findings if f.category == "weak_crypto"]

    @property
    def total_findings(self) -> int:
        return len(self.source_findings) + len(self.vulnerability_findings)

    def exceeds_threshold(self, threshold: Severity) -> bool:
        for finding in self.source_findings:
            if finding.severity.rank >= threshold.rank:
                return True
        for vuln in self.vulnerability_findings:
            if vuln.severity.rank >= threshold.rank:
                return True
        return False

    def to_dict(self) -> dict[str, object]:
        return {
            "metadata": {
                "target_path": self.target_path,
                "generated_at_utc": self.generated_at_utc,
                "duration_seconds": round(self.duration_seconds, 4),
            },
            "summary": {
                "scanned_files": self.scanned_files,
                "dependencies_checked": self.dependencies_checked,
                "total_findings": self.total_findings,
                "secret_findings": len(self.secret_findings),
                "weak_crypto_findings": len(self.weak_crypto_findings),
                "vulnerable_dependencies": len(self.vulnerability_findings),
                "scan_errors": len(self.errors),
            },
            "secret_findings": [f.to_dict() for f in self.secret_findings],
            "weak_crypto_findings": [f.to_dict() for f in self.weak_crypto_findings],
            "vulnerable_dependencies": [v.to_dict() for v in self.vulnerability_findings],
            "errors": list(self.errors),
        }
