"""Recursive source-code scanner for hardcoded secrets and weak cryptography."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterable

from depguard.config import DepGuardConfig
from depguard.ignore import IgnoreMatcher
from depguard.models import SourceFinding
from depguard.patterns import ALL_RULES, DetectionRule, is_placeholder
from depguard.redaction import redact_secret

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


def iter_source_files(
    root: Path,
    *,
    max_file_size_bytes: int,
    ignore_matcher: IgnoreMatcher | None = None,
) -> Iterable[Path]:
    """Yield supported source files under root while respecting ignore rules."""
    matcher = ignore_matcher or IgnoreMatcher.from_root(root)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if matcher.is_ignored(rel):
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

    is_env_file = (
        file_path.name.lower() in SUPPORTED_FILENAMES
        or file_path.name.lower().startswith(".env.")
        or suffix == ".env"
    )

    for line_no, line in enumerate(content.splitlines(), start=1):
        if len(line) > 4000:
            # Avoid catastrophic regex backtracking on minified single-line blobs.
            continue
        is_comment = _is_comment_line(line, suffix)
        for rule in rules:
            if rule.skip_comments and is_comment:
                continue
            if rule.env_files_only and not is_env_file:
                continue
            for match in rule.pattern.finditer(line):
                if rule.secret_group and rule.secret_group in match.groupdict():
                    raw_value = match.group(rule.secret_group)
                    if is_placeholder(raw_value):
                        continue
                    evidence = redact_secret(raw_value, rule_id=rule.rule_id)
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
    respect_ignore: bool = True,
) -> tuple[int, list[SourceFinding]]:
    """Recursively scan target repository and return (scanned_files, findings)."""
    cfg = config or DepGuardConfig()
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if root.is_file():
        return 1, scan_file(root, root=root.parent, rules=rules)

    matcher = IgnoreMatcher.from_root(root, enabled=respect_ignore)
    scanned_files = 0
    findings: list[SourceFinding] = []
    seen: set[tuple[str, str, int, str]] = set()

    for path in iter_source_files(
        root, max_file_size_bytes=cfg.max_file_size_bytes, ignore_matcher=matcher
    ):
        scanned_files += 1
        for finding in scan_file(path, root=root, rules=rules):
            key = finding.dedup_key()
            if key not in seen:
                seen.add(key)
                findings.append(finding)

    return scanned_files, findings
