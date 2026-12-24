"""Recursive source-code scanner for hardcoded secrets and weak cryptography."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterable

from depguard.config import DepGuardConfig
from depguard.models import SourceFinding
from depguard.patterns import ALL_RULES, DetectionRule, is_placeholder

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".java",
        ".go",
        ".json",
        ".yaml",
        ".yml",
        ".env",
    }
)

SUPPORTED_FILENAMES: frozenset[str] = frozenset({".env", ".env.example", ".env.local"})

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".depguard_cache",
        "dist",
        "build",
        "egg-info",
    }
)


def _is_supported_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in SUPPORTED_FILENAMES or name_lower.startswith(".env."):
        return True
    return path.suffix.lower() in SUPPORTED_EXTENSIONS


def _is_comment_line(line: str, suffix: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if suffix in {".py", ".yaml", ".yml", ".env"} or suffix == "":
        return stripped.startswith("#")
    if suffix in {".js", ".ts", ".jsx", ".tsx", ".java", ".go"}:
        return (
            stripped.startswith("//")
            or stripped.startswith("/*")
            or stripped.startswith("*")
        )
    return False


def _mask_secret(value: str) -> str:
    """Fallback minimal redaction before dedicated redaction module is wired."""
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}...{value[-2:]}"


def iter_source_files(root: Path, *, max_file_size_bytes: int) -> Iterable[Path]:
    """Yield supported source files under root while skipping generated directories."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(
            part in DEFAULT_IGNORED_DIRS or part.endswith(".egg-info")
            for part in path.relative_to(root).parts[:-1]
        ):
            continue
        if not _is_supported_file(path):
            continue
        try:
            if path.stat().st_size > max_file_size_bytes:
                logger.debug("Skipping oversized file: %s", path)
                continue
        except OSError as exc:
            logger.warning("Cannot stat file %s: %s", path, exc)
            continue
        yield path


def scan_file(
    file_path: Path,
    *,
    root: Path,
    rules: tuple[DetectionRule, ...] = ALL_RULES,
) -> list[SourceFinding]:
    """Scan a single file line by line and return deduplicated findings."""
    findings: list[SourceFinding] = []
    seen: set[tuple[str, str, int, str]] = set()
    rel_path = file_path.relative_to(root).as_posix()
    suffix = file_path.suffix.lower()

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Unable to read %s: %s", file_path, exc)
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        if len(line) > 4000:
            # Avoid catastrophic regex backtracking on minified single-line blobs.
            continue
        is_comment = _is_comment_line(line, suffix)
        for rule in rules:
            if rule.skip_comments and is_comment:
                continue
            for match in rule.pattern.finditer(line):
                if rule.secret_group and rule.secret_group in match.groupdict():
                    raw_value = match.group(rule.secret_group)
                    if is_placeholder(raw_value):
                        continue
                    evidence = _mask_secret(raw_value)
                else:
                    evidence = match.group(0).strip()[:80]

                finding = SourceFinding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    file_path=rel_path,
                    line_number=line_no,
                    evidence=evidence,
                    description=rule.description,
                )
                key = finding.dedup_key()
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)

    return findings


def scan_repository(
    target: Path | str,
    *,
    config: DepGuardConfig | None = None,
    rules: tuple[DetectionRule, ...] = ALL_RULES,
) -> tuple[int, list[SourceFinding]]:
    """Recursively scan target repository and return (scanned_files, findings)."""
    cfg = config or DepGuardConfig()
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if root.is_file():
        return 1, scan_file(root, root=root.parent, rules=rules)

    scanned_files = 0
    findings: list[SourceFinding] = []
    seen: set[tuple[str, str, int, str]] = set()

    for path in iter_source_files(root, max_file_size_bytes=cfg.max_file_size_bytes):
        scanned_files += 1
        for finding in scan_file(path, root=root, rules=rules):
            key = finding.dedup_key()
            if key not in seen:
                seen.add(key)
                findings.append(finding)

    return scanned_files, findings
