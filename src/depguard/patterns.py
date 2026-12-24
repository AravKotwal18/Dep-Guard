"""Detection rules for hardcoded secrets and weak cryptographic algorithms."""

from __future__ import annotations

import re
from dataclasses import dataclass

from depguard.config import Severity


@dataclass(frozen=True)
class DetectionRule:
    """Regex-based source code detection rule."""

    rule_id: str
    category: str  # "secret" | "weak_crypto"
    severity: Severity
    confidence: str  # "high" | "medium" | "low"
    pattern: re.Pattern[str]
    description: str
    secret_group: str | None = None
    skip_comments: bool = False
    env_files_only: bool = False


_PLACEHOLDER_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"your[_-]?api[_-]?key", re.IGNORECASE),
    re.compile(r"your[_-]?secret", re.IGNORECASE),
    re.compile(r"your[_-]?token", re.IGNORECASE),
    re.compile(r"your[_-]?password", re.IGNORECASE),
    re.compile(r"example[_-]?(?:password|secret|key|token)", re.IGNORECASE),
    re.compile(r"changeme|change[_-]?me|replace[_-]?me", re.IGNORECASE),
    re.compile(r"<[^>]+>"),
    re.compile(r"\$\{[^}]+\}"),
    re.compile(r"^(?:xxx+|todo|none|null|true|false|dummy|placeholder|sample|test)$", re.IGNORECASE),
]


def is_placeholder(value: str) -> bool:
    """Return True when a candidate secret value is clearly a documentation placeholder."""
    stripped = value.strip().strip("'\"")
    if not stripped:
        return True
    return any(pat.search(stripped) for pat in _PLACEHOLDER_PATTERNS)


SECRET_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="SEC001",
        category="secret",
        severity=Severity.CRITICAL,
        confidence="high",
        pattern=re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        description="Potential AWS access key ID hardcoded in source code.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC002",
        category="secret",
        severity=Severity.CRITICAL,
        confidence="high",
        pattern=re.compile(r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,})\b"),
        description="Potential GitHub personal access token or app token hardcoded in source code.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC003",
        category="secret",
        severity=Severity.CRITICAL,
        confidence="high",
        pattern=re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)"
        ),
        description="Private key header detected in source code; private keys should never be committed.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC004",
        category="secret",
        severity=Severity.HIGH,
        confidence="high",
        pattern=re.compile(
            r"\b(?P<secret>(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://[^\s:/@'\"`]+:[^\s@'\"`]+@[^\s'\"`]+)",
            re.IGNORECASE,
        ),
        description="Database connection string containing embedded credentials.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC005",
        category="secret",
        severity=Severity.HIGH,
        confidence="medium",
        pattern=re.compile(
            r"""(?i)\b(?:api[_-]?key|x[_-]?api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*["'](?P<secret>[^"'\s]{12,})["']"""
        ),
        description="Potential hardcoded API key, access token, or secret key assignment.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC006",
        category="secret",
        severity=Severity.HIGH,
        confidence="medium",
        pattern=re.compile(
            r"""(?i)\b(?:password|passwd|db[_-]?password|admin[_-]?pass)\b\s*[:=]\s*["'](?P<secret>[^"'\s]{8,})["']"""
        ),
        description="Potential hardcoded password assignment in source code.",
        secret_group="secret",
    ),
    DetectionRule(
        rule_id="SEC007",
        category="secret",
        severity=Severity.HIGH,
        confidence="medium",
        pattern=re.compile(
            r"""(?im)^(?:export\s+)?(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*["']?(?P<secret>[^\s#"']{10,})["']?\s*$"""
        ),
        description="Potential credential or secret value defined in an environment file or config.",
        secret_group="secret",
        env_files_only=True,
    ),
)

WEAK_CRYPTO_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="CRYPTO001",
        category="weak_crypto",
        severity=Severity.MEDIUM,
        confidence="medium",
        pattern=re.compile(
            r"""(?:\bhashlib\.md5\s*\(|\bhashlib\.new\s*\(\s*["']md5["']|\bcrypto\.createHash\s*\(\s*["']md5["']|\bMessageDigest\.getInstance\s*\(\s*["']MD5["']|\bmd5\.New\s*\(|\bmd5\.Sum\s*\()"""
        ),
        description=(
            "MD5 hashing usage detected. MD5 is cryptographically broken for collision resistance; "
            "it may still be acceptable for non-security checksums, so review usage context."
        ),
        skip_comments=True,
    ),
    DetectionRule(
        rule_id="CRYPTO002",
        category="weak_crypto",
        severity=Severity.MEDIUM,
        confidence="medium",
        pattern=re.compile(
            r"""(?:\bhashlib\.sha1\s*\(|\bhashlib\.new\s*\(\s*["']sha-?1["']|\bcrypto\.createHash\s*\(\s*["']sha1["']|\bMessageDigest\.getInstance\s*\(\s*["']SHA-?1["']|\bsha1\.New\s*\(|\bsha1\.Sum\s*\()""",
            re.IGNORECASE,
        ),
        description=(
            "SHA-1 hashing usage detected. SHA-1 is vulnerable to practical collision attacks and "
            "should not be used for passwords, signatures, or integrity-critical security controls."
        ),
        skip_comments=True,
    ),
    DetectionRule(
        rule_id="CRYPTO003",
        category="weak_crypto",
        severity=Severity.LOW,
        confidence="low",
        pattern=re.compile(
            r"""(?:\bDES\.new\s*\(|\bRC4\.new\s*\(|\bARC4\.new\s*\(|\bCipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES/ECB)[^"']*["'])"""
        ),
        description=(
            "Legacy or weak cipher usage detected (DES, RC4, or ECB mode). "
            "Prefer authenticated encryption such as AES-GCM or ChaCha20-Poly1305."
        ),
        skip_comments=True,
    ),
)

ALL_RULES: tuple[DetectionRule, ...] = SECRET_RULES + WEAK_CRYPTO_RULES
