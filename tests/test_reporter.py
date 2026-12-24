"""Tests for terminal/JSON reporting and CLI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from depguard.cli import main as cli_main
from depguard.config import Severity
from depguard.models import ScanReport, SourceFinding
from depguard.reporter import render_terminal_report, write_json_report


def test_json_and_terminal_reporting(tmp_path: Path) -> None:
    report = ScanReport(
        target_path=".",
        scanned_files=2,
        dependencies_checked=1,
        generated_at_utc="2026-12-24T12:00:00Z",
        duration_seconds=0.12,
        source_findings=[
            SourceFinding(
                rule_id="SEC005",
                category="secret",
                severity=Severity.HIGH,
                confidence="medium",
                file_path="app.py",
                line_number=10,
                evidence="sk_f...123 (redacted, len=18)",
                description="Potential hardcoded API key.",
            )
        ],
    )
    text = render_terminal_report(report, use_color=False)
    assert "DepGuard Security Scan Summary" in text
    assert "[HIGH] SEC005 app.py:10" in text

    out = write_json_report(report, tmp_path / "report.json")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["secret_findings"] == 1
    assert data["summary"]["total_findings"] == 1
    assert data["secret_findings"][0]["rule_id"] == "SEC005"


def test_cli_exit_codes_and_json_output(temp_repo: Path, tmp_path: Path) -> None:
    clean_file = temp_repo / "clean.py"
    clean_file.write_text("print('hello')\n", encoding="utf-8")
    report_path = tmp_path / "out.json"

    assert (
        cli_main(["scan", str(temp_repo), "--secrets", "--json", str(report_path)]) == 0
    )
    assert report_path.is_file()

    vuln_file = temp_repo / "vuln.py"
    vuln_file.write_text('api_key = "sk_synthetic_abcdef123456"\n', encoding="utf-8")
    assert cli_main(["scan", str(temp_repo), "--secrets", "--fail-on", "high"]) == 1
    assert cli_main(["scan", str(temp_repo), "--secrets", "--fail-on", "critical"]) == 0
    assert cli_main(["scan", str(tmp_path / "nonexistent")]) == 2
