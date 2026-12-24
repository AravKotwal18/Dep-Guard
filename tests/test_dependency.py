"""Tests for dependency manifest and lockfile parsers."""

from __future__ import annotations

import json
from pathlib import Path

from depguard.dependency import (
    discover_and_parse_dependencies,
    parse_dependency_file,
    parse_package_lock_json,
    parse_pipfile_lock,
    parse_pyproject_toml,
    parse_requirements_txt,
)


def test_parse_requirements_txt_exact_pins_only(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "\n".join(
            [
                "# Comment line",
                "-r other.txt",
                "requests==2.31.0",
                "Flask[async]==2.3.2 ; python_version >= '3.11'",
                "pytest>=8.0.0",
                "requests==2.31.0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    deps = parse_requirements_txt(req)
    assert [(d.name, d.version, d.ecosystem) for d in deps] == [
        ("requests", "2.31.0", "PyPI"),
        ("Flask", "2.3.2", "PyPI"),
    ]


def test_parse_pyproject_toml(tmp_path: Path) -> None:
    toml = tmp_path / "pyproject.toml"
    toml.write_text(
        """
[project]
name = "demo"
dependencies = ["httpx==0.27.0", "click>=8.0"]

[project.optional-dependencies]
dev = ["pytest==8.2.0"]
""",
        encoding="utf-8",
    )
    deps = parse_pyproject_toml(toml)
    assert {(d.name, d.version) for d in deps} == {("httpx", "0.27.0"), ("pytest", "8.2.0")}


def test_parse_pipfile_lock(tmp_path: Path) -> None:
    lock = tmp_path / "Pipfile.lock"
    lock.write_text(
        json.dumps(
            {
                "default": {"django": {"version": "==4.2.1"}},
                "develop": {"black": {"version": "==24.4.0"}},
            }
        ),
        encoding="utf-8",
    )
    deps = parse_pipfile_lock(lock)
    assert {(d.name, d.version, d.ecosystem) for d in deps} == {
        ("django", "4.2.1", "PyPI"),
        ("black", "24.4.0", "PyPI"),
    }


def test_parse_package_lock_v3_and_v1(tmp_path: Path) -> None:
    v3 = tmp_path / "v3" / "package-lock.json"
    v3.parent.mkdir()
    v3.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/foo/node_modules/axios": {"version": "0.21.1"},
                },
            }
        ),
        encoding="utf-8",
    )
    deps_v3 = parse_package_lock_json(v3)
    assert {(d.name, d.version, d.ecosystem) for d in deps_v3} == {
        ("lodash", "4.17.20", "npm"),
        ("axios", "0.21.1", "npm"),
    }

    v1 = tmp_path / "v1" / "package-lock.json"
    v1.parent.mkdir()
    v1.write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {"version": "4.17.1"},
                },
            }
        ),
        encoding="utf-8",
    )
    deps_v1 = parse_package_lock_json(v1)
    assert [(d.name, d.version, d.ecosystem) for d in deps_v1] == [
        ("express", "4.17.1", "npm")
    ]


def test_discover_and_parse_dependencies_respects_ignore(temp_repo: Path) -> None:
    (temp_repo / ".depguardignore").write_text("examples/\n", encoding="utf-8")
    (temp_repo / "examples").mkdir()
    (temp_repo / "examples" / "requirements.txt").write_text("ignored==1.0.0\n", encoding="utf-8")
    (temp_repo / "requirements.txt").write_text("httpx==0.27.0\n", encoding="utf-8")

    deps = discover_and_parse_dependencies(temp_repo, respect_ignore=True)
    assert [(d.name, d.version) for d in deps] == [("httpx", "0.27.0")]
    assert len(parse_dependency_file(temp_repo / "requirements.txt")) == 1
