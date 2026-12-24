"""Parsers for Python and JavaScript dependency manifests and lock files.

Supports:
- requirements.txt (exact pinned versions `==`)
- pyproject.toml (PEP 621 `project.dependencies` and optional-dependencies with `==`)
- package-lock.json (npm lockfile v1/v2/v3)
- Pipfile.lock (Pipenv lockfile default & develop sections)
"""

from __future__ import annotations

import json
import logging
import re
import tomllib
from pathlib import Path

from depguard.ignore import IgnoreMatcher
from depguard.models import DependencySpec

logger = logging.getLogger(__name__)

_PINNED_PY_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*(?P<version>[A-Za-z0-9][A-Za-z0-9._+!-]*)"
)

MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {"requirements.txt", "pyproject.toml", "package-lock.json", "Pipfile.lock"}
)


def parse_requirements_txt(file_path: Path, *, source_label: str | None = None) -> list[DependencySpec]:
    """Extract exactly pinned (`==`) PyPI dependencies from requirements.txt."""
    label = source_label or file_path.name
    deps: list[DependencySpec] = []
    seen: set[tuple[str, str]] = set()

    for raw_line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        # Drop environment markers before matching.
        line = line.split(";", 1)[0].strip()
        match = _PINNED_PY_RE.match(line)
        if match is None:
            continue
        name = match.group("name")
        version = match.group("version")
        key = (name.lower(), version)
        if key not in seen:
            seen.add(key)
            deps.append(DependencySpec(name=name, version=version, ecosystem="PyPI", source_file=label))

    return deps


def parse_pyproject_toml(file_path: Path, *, source_label: str | None = None) -> list[DependencySpec]:
    """Extract exactly pinned (`==`) PyPI dependencies from pyproject.toml."""
    label = source_label or file_path.name
    try:
        data = tomllib.loads(file_path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError as exc:
        logger.warning("Failed to parse TOML in %s: %s", file_path, exc)
        return []

    raw_specs: list[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        deps_field = project.get("dependencies", [])
        if isinstance(deps_field, list):
            raw_specs.extend(s for s in deps_field if isinstance(s, str))
        opt_field = project.get("optional-dependencies", {})
        if isinstance(opt_field, dict):
            for group_deps in opt_field.values():
                if isinstance(group_deps, list):
                    raw_specs.extend(s for s in group_deps if isinstance(s, str))

    deps: list[DependencySpec] = []
    seen: set[tuple[str, str]] = set()
    for spec in raw_specs:
        cleaned = spec.split(";", 1)[0].strip()
        match = _PINNED_PY_RE.match(cleaned)
        if match is None:
            continue
        name = match.group("name")
        version = match.group("version")
        key = (name.lower(), version)
        if key not in seen:
            seen.add(key)
            deps.append(DependencySpec(name=name, version=version, ecosystem="PyPI", source_file=label))

    return deps


def parse_pipfile_lock(file_path: Path, *, source_label: str | None = None) -> list[DependencySpec]:
    """Extract pinned PyPI dependencies from Pipfile.lock."""
    label = source_label or file_path.name
    try:
        data = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse JSON in %s: %s", file_path, exc)
        return []

    deps: list[DependencySpec] = []
    seen: set[tuple[str, str]] = set()
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for pkg_name, meta in entries.items():
            if not isinstance(meta, dict):
                continue
            raw_version = meta.get("version", "")
            if not isinstance(raw_version, str):
                continue
            version = raw_version.strip().lstrip("=")
            if not version:
                continue
            key = (pkg_name.lower(), version)
            if key not in seen:
                seen.add(key)
                deps.append(
                    DependencySpec(
                        name=pkg_name, version=version, ecosystem="PyPI", source_file=label
                    )
                )
    return deps


def parse_package_lock_json(file_path: Path, *, source_label: str | None = None) -> list[DependencySpec]:
    """Extract npm dependencies from package-lock.json (v1, v2, and v3)."""
    label = source_label or file_path.name
    try:
        data = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse JSON in %s: %s", file_path, exc)
        return []

    deps: list[DependencySpec] = []
    seen: set[tuple[str, str]] = set()

    # lockfileVersion 2 / 3 `packages` map
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version.strip():
                continue
            marker = "node_modules/"
            idx = pkg_path.rfind(marker)
            name = pkg_path[idx + len(marker) :] if idx != -1 else pkg_path
            if not name:
                continue
            key = (name.lower(), version.strip())
            if key not in seen:
                seen.add(key)
                deps.append(
                    DependencySpec(name=name, version=version.strip(), ecosystem="npm", source_file=label)
                )

    # lockfileVersion 1 `dependencies` map (fallback when `packages` absent)
    elif isinstance(data.get("dependencies"), dict):
        def _walk(dep_map: dict[str, object]) -> None:
            for name, meta in dep_map.items():
                if not isinstance(meta, dict):
                    continue
                version = meta.get("version")
                if isinstance(version, str) and version.strip():
                    key = (name.lower(), version.strip())
                    if key not in seen:
                        seen.add(key)
                        deps.append(
                            DependencySpec(
                                name=name, version=version.strip(), ecosystem="npm", source_file=label
                            )
                        )
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    _walk(nested)

        _walk(data["dependencies"])

    return deps


def parse_dependency_file(file_path: Path | str, *, source_label: str | None = None) -> list[DependencySpec]:
    """Dispatch dependency parsing based on manifest filename."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dependency file not found: {path}")

    name = path.name
    if name == "requirements.txt" or (name.startswith("requirements") and path.suffix == ".txt"):
        return parse_requirements_txt(path, source_label=source_label)
    if name == "pyproject.toml":
        return parse_pyproject_toml(path, source_label=source_label)
    if name == "Pipfile.lock":
        return parse_pipfile_lock(path, source_label=source_label)
    if name == "package-lock.json":
        return parse_package_lock_json(path, source_label=source_label)
    raise ValueError(f"Unsupported dependency manifest format: {path.name}")


def discover_and_parse_dependencies(
    target: Path | str, *, respect_ignore: bool = True
) -> list[DependencySpec]:
    """Find supported dependency manifests under target and parse all pinned packages."""
    root = Path(target).resolve()
    if root.is_file():
        return parse_dependency_file(root, source_label=root.name)

    matcher = IgnoreMatcher.from_root(root, enabled=respect_ignore)
    all_deps: list[DependencySpec] = []
    seen: set[tuple[str, str, str]] = set()

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if matcher.is_ignored(rel):
            continue
        if path.name not in MANIFEST_FILENAMES and not (
            path.name.startswith("requirements") and path.suffix == ".txt"
        ):
            continue
        for dep in parse_dependency_file(path, source_label=rel.as_posix()):
            key = (dep.ecosystem, dep.name.lower(), dep.version)
            if key not in seen:
                seen.add(key)
                all_deps.append(dep)

    return all_deps
