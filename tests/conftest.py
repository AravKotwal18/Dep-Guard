"""Shared pytest fixtures for DepGuard."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def temp_repo(tmp_path: Path) -> Path:
    """Create a fresh temporary repository directory."""
    repo = tmp_path / "repo"
    repo.mkdir()
    return repo
