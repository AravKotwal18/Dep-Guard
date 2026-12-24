"""Tests for recursive scanning, line numbers, redaction, weak crypto, and ignore files."""

from __future__ import annotations

from pathlib import Path

from depguard.patterns import SECRET_RULES, WEAK_CRYPTO_RULES
from depguard.scanner import scan_file, scan_repository


def test_scanner_detects_secrets_with_accurate_line_numbers_and_redaction(
    temp_repo: Path,
) -> None:
    fake_secret = "sk_live_synthetic_value_998877"
    target = temp_repo / "app.py"
    target.write_text(
        "\n".join(
            [
                "# Normal header",
                "x = 1",
                f'api_key = "{fake_secret}"',
                'password = "example_password"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    scanned, findings = scan_repository(temp_repo, rules=SECRET_RULES)
    assert scanned == 1
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC005"
    assert findings[0].line_number == 3
    assert findings[0].file_path == "app.py"
    assert fake_secret not in findings[0].evidence


def test_scanner_respects_depguardignore_and_default_dirs(temp_repo: Path) -> None:
    (temp_repo / ".depguardignore").write_text(
        "# Ignore fixtures and logs\nfixtures/\n*.ignored.py\n\n",
        encoding="utf-8",
    )
    (temp_repo / "fixtures").mkdir()
    (temp_repo / "fixtures" / "secret.py").write_text('password = "FakePassword123!"\n', encoding="utf-8")
    (temp_repo / "skip.ignored.py").write_text('password = "FakePassword123!"\n', encoding="utf-8")
    (temp_repo / "node_modules").mkdir()
    (temp_repo / "node_modules" / "lib.js").write_text('password = "FakePassword123!"\n', encoding="utf-8")
    (temp_repo / "main.py").write_text('password = "FakePassword123!"\n', encoding="utf-8")

    scanned, findings = scan_repository(temp_repo, rules=SECRET_RULES, respect_ignore=True)
    assert scanned == 1
    assert [f.file_path for f in findings] == ["main.py"]

    # Overriding ignore rules picks up fixtures/ and skip.ignored.py (still skips node_modules/).
    scanned_all, findings_all = scan_repository(temp_repo, rules=SECRET_RULES, respect_ignore=False)
    assert scanned_all == 3
    assert len(findings_all) == 3


def test_scanner_skips_weak_crypto_in_comments(temp_repo: Path) -> None:
    py_file = temp_repo / "hashing.py"
    py_file.write_text(
        "\n".join(
            [
                "# Do not use hashlib.md5() for passwords",
                "import hashlib",
                "digest = hashlib.md5(b'hello').hexdigest()",
                "sig = hashlib.sha1(b'world').hexdigest()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    findings = scan_file(py_file, root=temp_repo, rules=WEAK_CRYPTO_RULES)
    assert [(f.rule_id, f.line_number) for f in findings] == [
        ("CRYPTO001", 3),
        ("CRYPTO002", 4),
    ]


def test_scanner_deduplicates_identical_rule_match_on_same_line(temp_repo: Path) -> None:
    js_file = temp_repo / "dup.js"
    js_file.write_text(
        'const a = crypto.createHash("md5"); const b = crypto.createHash("md5");\n',
        encoding="utf-8",
    )
    findings = scan_file(js_file, root=temp_repo, rules=WEAK_CRYPTO_RULES)
    assert len(findings) == 1
