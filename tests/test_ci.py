"""Validate GitHub Actions security workflow YAML configuration."""

from __future__ import annotations

from pathlib import Path

import yaml


def test_security_workflow_is_valid_yaml() -> None:
    workflow_path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "security.yml"
    assert workflow_path.is_file()
    data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert "jobs" in data
    # PyYAML parses bare `on` key as boolean True under YAML 1.1.
    triggers = data.get("on", data.get(True))
    assert "push" in triggers
    assert "pull_request" in triggers
