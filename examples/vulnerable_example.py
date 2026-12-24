"""Synthetic vulnerable sample file for demonstrating DepGuard.

This file is excluded from default repository scans via `.depguardignore`.
All credentials below are intentionally fake placeholders.
"""

import hashlib

# Fake hardcoded API key (synthetic example)
API_KEY = "sk_fake_demo_value_000111222333"

# Fake database URL with dummy credentials
DATABASE_URL = "postgresql://demo_user:FakeDemoPass99@db.example.test:5432/demo"

# Weak hashing examples
def legacy_md5_checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def legacy_sha1_checksum(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
