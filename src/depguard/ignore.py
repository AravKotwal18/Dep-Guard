"""Ignore-file loading and path matching for .depguardignore."""

from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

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
    }
)


@dataclass
class IgnoreMatcher:
    """Evaluates default generated directories and .depguardignore glob rules."""

    patterns: list[str] = field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_root(cls, root: Path, *, enabled: bool = True) -> IgnoreMatcher:
        """Load .depguardignore from root directory if present and enabled."""
        if not enabled:
            return cls(patterns=[], enabled=False)

        ignore_file = root / ".depguardignore"
        if not ignore_file.is_file():
            return cls(patterns=[], enabled=True)

        patterns: list[str] = []
        try:
            for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line.replace("\\", "/"))
        except OSError as exc:
            logger.warning("Failed reading .depguardignore at %s: %s", ignore_file, exc)

        return cls(patterns=patterns, enabled=True)

    def is_ignored_dir(self, dir_name: str) -> bool:
        return dir_name in DEFAULT_IGNORED_DIRS or dir_name.endswith(".egg-info")

    def is_ignored(self, rel_path: Path | str) -> bool:
        """Return True if rel_path should be skipped by default or .depguardignore."""
        rel_str = rel_path.as_posix() if isinstance(rel_path, Path) else str(rel_path).replace("\\", "/")
        rel_parts = [p for p in rel_str.split("/") if p]
        if any(self.is_ignored_dir(part) for part in rel_parts[:-1]):
            return True
        if not self.enabled or not self.patterns:
            return False

        file_name = rel_parts[-1] if rel_parts else rel_str
        for raw_pattern in self.patterns:
            pat = raw_pattern
            dir_only = pat.endswith("/")
            if dir_only:
                dir_pat = pat.rstrip("/")
                if dir_pat in rel_parts[:-1] or rel_str.startswith(dir_pat + "/"):
                    return True
                continue

            if pat.startswith("/"):
                anchor = pat.lstrip("/")
                if fnmatch.fnmatch(rel_str, anchor):
                    return True
                continue

            if "/" in pat:
                if fnmatch.fnmatch(rel_str, pat) or fnmatch.fnmatch(rel_str, f"*/{pat}"):
                    return True
            else:
                if (
                    fnmatch.fnmatch(file_name, pat)
                    or fnmatch.fnmatch(rel_str, pat)
                    or any(fnmatch.fnmatch(part, pat) for part in rel_parts[:-1])
                ):
                    return True

        return False
