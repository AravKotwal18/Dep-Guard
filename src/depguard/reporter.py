"""Terminal and structured JSON reporting for DepGuard."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TextIO

from depguard.config import Severity
from depguard.models import ScanReport

_ANSI_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFORMATIONAL: "\033[37m",
}
_RESET = "\033[0m"


def _supports_color(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


def _colorize(label: str, severity: Severity, *, use_color: bool) -> str:
    if not use_color:
        return label
    return f"{_ANSI_COLORS.get(severity, '')}{label}{_RESET}"


def render_terminal_report(
    report: ScanReport,
    *,
    stream: TextIO | None = None,
    use_color: bool | None = None,
) -> str:
    """Format a human-readable scan summary with optional ANSI colors."""
    target_stream = stream if stream is not None else sys.stdout
    color = _supports_color(target_stream) if use_color is None else use_color

    lines: list[str] = [
        "DepGuard Security Scan Summary",
        "------------------------------",
        f"Target: {report.target_path}",
        f"Scanned files: {report.scanned_files}",
        f"Dependencies checked: {report.dependencies_checked}",
        f"Duration: {report.duration_seconds:.3f}s",
        (
            f"Findings: total={report.total_findings} "
            f"(secrets={len(report.secret_findings)}, "
            f"weak_crypto={len(report.weak_crypto_findings)}, "
            f"vulnerabilities={len(report.vulnerability_findings)})"
        ),
    ]

    if report.secret_findings:
        lines.extend(["", "Secret Findings:"])
        for f in report.secret_findings:
            sev = _colorize(f.severity.value.upper(), f.severity, use_color=color)
            lines.append(
                f"  [{sev}] {f.rule_id} {f.file_path}:{f.line_number} "
                f"(confidence={f.confidence}) {f.evidence}"
            )
            lines.append(f"         {f.description}")

    if report.weak_crypto_findings:
        lines.extend(["", "Weak Cryptography Findings:"])
        for f in report.weak_crypto_findings:
            sev = _colorize(f.severity.value.upper(), f.severity, use_color=color)
            lines.append(
                f"  [{sev}] {f.rule_id} {f.file_path}:{f.line_number} "
                f"(confidence={f.confidence}) {f.evidence}"
            )
            lines.append(f"         {f.description}")

    if report.vulnerability_findings:
        lines.extend(["", "Vulnerable Dependencies:"])
        for v in report.vulnerability_findings:
            sev = _colorize(v.severity.value.upper(), v.severity, use_color=color)
            lines.append(
                f"  [{sev}] {v.vuln_id} {v.package_name}=={v.installed_version} "
                f"({v.ecosystem}, {v.source_file}, severity_source={v.severity_source})"
            )
            lines.append(f"         {v.summary}")
            if v.affected_ranges:
                lines.append(f"         Affected: {'; '.join(v.affected_ranges[:3])}")
            if v.references:
                lines.append(f"         Ref: {v.references[0]}")

    if report.errors:
        lines.extend(["", "Scan Errors:"])
        for err in report.errors:
            lines.append(f"  - {err}")

    return "\n".join(lines) + "\n"


def write_json_report(report: ScanReport, output_path: Path | str) -> Path:
    """Serialize ScanReport to a UTF-8 JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path
