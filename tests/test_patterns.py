"""Tests for secret, placeholder, redaction, and weak-crypto rules."""

from __future__ import annotations

from depguard.patterns import SECRET_RULES, WEAK_CRYPTO_RULES, is_placeholder
from depguard.redaction import redact_secret


def test_placeholder_detection() -> None:
    for val in (
        "YOUR_API_KEY_HERE",
        "example_password",
        "<YOUR_SECRET>",
        "${API_TOKEN}",
        "changeme",
        "",
    ):
        assert is_placeholder(val) is True, f"Expected placeholder for {val!r}"

    assert is_placeholder("s3cr3tValue987654") is False


def test_secret_redaction_never_exposes_full_value() -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    redacted_aws = redact_secret(fake_aws, rule_id="SEC001")
    assert fake_aws not in redacted_aws
    assert "len=20" in redacted_aws

    fake_conn = "postgresql://dbuser:SuperFakePass99@db.example.test:5432/app"
    redacted_conn = redact_secret(fake_conn, rule_id="SEC004")
    assert "SuperFakePass99" not in redacted_conn
    assert "postgresql://dbuser:***@db.example.test:5432/app" == redacted_conn

    pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
    assert redact_secret(pem, rule_id="SEC003") == "[REDACTED PRIVATE KEY HEADER]"


def test_secret_rules_match_synthetic_fixtures() -> None:
    # Build synthetic tokens dynamically so static scanners don't flag test code.
    samples = {
        "SEC001": 'aws_key = "' + "AKIA" + "1234567890ABCDEF" + '"',
        "SEC002": 'gh = "' + "ghp_" + "A" * 36 + '"',
        "SEC003": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "SEC004": 'DB = "postgres://alice:FakePass123@localhost:5432/prod"',
        "SEC005": 'api_key = "sk_fake_1234567890abcdef"',
        "SEC006": 'password = "FakePassword123!"',
        "SEC007": "APP_SECRET_KEY=synthetic_env_secret_value_123",
    }
    rules_by_id = {r.rule_id: r for r in SECRET_RULES}
    for rule_id, line in samples.items():
        assert rules_by_id[rule_id].pattern.search(line) is not None, f"{rule_id} did not match"


def test_weak_crypto_rules_match_supported_languages() -> None:
    rules_by_id = {r.rule_id: r for r in WEAK_CRYPTO_RULES}
    assert rules_by_id["CRYPTO001"].pattern.search("hashlib.md5(data)")
    assert rules_by_id["CRYPTO001"].pattern.search('crypto.createHash("md5")')
    assert rules_by_id["CRYPTO001"].pattern.search('MessageDigest.getInstance("MD5")')
    assert rules_by_id["CRYPTO001"].pattern.search("md5.New()")

    assert rules_by_id["CRYPTO002"].pattern.search("hashlib.sha1(data)")
    assert rules_by_id["CRYPTO002"].pattern.search('crypto.createHash("sha1")')
    assert rules_by_id["CRYPTO002"].pattern.search('MessageDigest.getInstance("SHA-1")')
    assert rules_by_id["CRYPTO002"].pattern.search("sha1.Sum(b)")

    assert rules_by_id["CRYPTO003"].pattern.search('Cipher.getInstance("AES/ECB/PKCS5Padding")')
