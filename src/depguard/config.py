"""Configuration management, severity definitions, and logging setup for DepGuard."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    """Conservative security finding severity levels ordered lowest to highest."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFORMATIONAL: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @classmethod
    def from_str(cls, raw: str) -> Severity:
        normalized = raw.strip().lower()
        if normalized == "info":
            normalized = "informational"
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Invalid severity {raw!r}. Expected one of: {valid}.") from exc


@dataclass(frozen=True)
class DepGuardConfig:
    """Runtime settings loaded from environment variables or defaults."""

    fail_on: Severity = Severity.HIGH
    osv_api_url: str = "https://api.osv.dev/v1/querybatch"
    osv_timeout_seconds: float = 15.0
    osv_max_retries: int = 2
    osv_batch_size: int = 500
    cache_dir: Path = Path(".depguard_cache")
    cache_ttl_seconds: int = 3600
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MiB
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> DepGuardConfig:
        """Build configuration from environment variables with safe defaults."""
        return cls(
            fail_on=Severity.from_str(os.getenv("DEPGUARD_FAIL_ON", "high")),
            osv_api_url=os.getenv("DEPGUARD_OSV_API_URL", "https://api.osv.dev/v1/querybatch"),
            osv_timeout_seconds=_parse_float_env("DEPGUARD_OSV_TIMEOUT", 15.0, minimum=1.0),
            osv_max_retries=_parse_int_env("DEPGUARD_OSV_MAX_RETRIES", 2, minimum=0),
            osv_batch_size=_parse_int_env("DEPGUARD_OSV_BATCH_SIZE", 500, minimum=1),
            cache_dir=Path(os.getenv("DEPGUARD_CACHE_DIR", ".depguard_cache")),
            cache_ttl_seconds=_parse_int_env("DEPGUARD_CACHE_TTL", 3600, minimum=0),
            max_file_size_bytes=_parse_int_env(
                "DEPGUARD_MAX_FILE_SIZE_BYTES", 2 * 1024 * 1024, minimum=1024
            ),
            log_level=os.getenv("DEPGUARD_LOG_LEVEL", "INFO").upper(),
        )


def _parse_int_env(name: str, default: int, *, minimum: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}.") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}.")
    return value


def _parse_float_env(name: str, default: float, *, minimum: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}.") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}.")
    return value


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging for CLI execution."""
    numeric = getattr(logging, level.upper(), None)
    if not isinstance(numeric, int):
        numeric = logging.INFO
    logging.basicConfig(
        level=numeric,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
