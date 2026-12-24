# DepGuard — Repository Secret & Dependency Vulnerability Scanner

DepGuard is a Python 3.11+ command-line security scanner that inspects software repositories for:

1. **Hardcoded secrets and credentials** (AWS keys, GitHub tokens, PEM private keys, database connection strings, API keys, passwords, and `.env` secrets) with automatic redaction.
2. **Weak cryptographic algorithms** (MD5, SHA-1, DES, RC4, and AES/ECB usage across Python, JavaScript, TypeScript, Java, and Go), skipping comment lines.
3. **Vulnerable pinned dependencies** via the live [OSV.dev](https://osv.dev/) batch API (`POST https://api.osv.dev/v1/querybatch`) across `requirements.txt`, `pyproject.toml`, `package-lock.json`, and `Pipfile.lock`.

> **Privacy:** DepGuard never transmits source code or detected secrets to OSV.dev. Only package names, versions, and ecosystem identifiers (`PyPI`, `npm`) are queried.

## Features

- Recursive scanning across `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.java`, `.go`, `.json`, `.yaml`, `.yml`, and `.env*` files.
- Automatic skipping of `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.pytest_cache`, `dist`, `build`, and `*.egg-info`.
- `.depguardignore` support (files, directories, glob patterns, comments, blank lines) with `--no-ignore` override.
- Placeholder filtering (e.g., `YOUR_API_KEY_HERE`, `example_password`, `<YOUR_SECRET>`, `${VAR}`).
- Mandatory secret redaction in terminal output and JSON reports — full secrets are never printed.
- Duplicate finding prevention.
- Local JSON caching with TTL, controlled retries, timeouts, and graceful handling of HTTP/network/malformed errors.
- Colored terminal output (when attached to a TTY) and structured JSON reporting.
- Configurable exit codes: `0` (clean / below threshold), `1` (threshold exceeded), `2` (execution/configuration error).
- GitHub Actions CI workflow (`.github/workflows/security.yml`) targeting Python 3.11, 3.12, and 3.13.

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

(On Linux/macOS, activate with `source .venv/bin/activate`.)

## CLI Usage

```powershell
# Scan everything (secrets + weak crypto + dependencies)
depguard scan .

# Scan only secrets
depguard scan . --secrets

# Scan only weak cryptographic usage
depguard scan . --weak-crypto

# Scan only dependency manifests against OSV.dev
depguard scan . --dependencies

# Check a single manifest file
depguard dependencies examples/requirements.txt

# Write a structured JSON report and fail on medium or higher
depguard scan . --json report.json --fail-on medium

# Override .depguardignore and bypass OSV cache
depguard scan examples --secrets --weak-crypto --no-ignore --no-cache
```

## Detection Rules

| Rule ID | Category | Severity | Description |
| --- | --- | --- | --- |
| `SEC001` | secret | critical | Hardcoded AWS access key ID (`AKIA`/`ASIA`) |
| `SEC002` | secret | critical | Hardcoded GitHub personal access / app token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `SEC003` | secret | critical | PEM private key header (`-----BEGIN ... PRIVATE KEY-----`) |
| `SEC004` | secret | high | Database connection string containing embedded credentials |
| `SEC005` | secret | high | Hardcoded API key, access token, or secret key assignment |
| `SEC006` | secret | high | Hardcoded password assignment |
| `SEC007` | secret | high | Credential assignment inside `.env` / `.env.*` files only |
| `CRYPTO001` | weak_crypto | medium | MD5 hashing API usage (`hashlib.md5`, `crypto.createHash("md5")`, etc.) |
| `CRYPTO002` | weak_crypto | medium | SHA-1 hashing API usage |
| `CRYPTO003` | weak_crypto | low | Legacy/weak ciphers (DES, RC4, AES/ECB) |

## Severity Levels

Conservative ordering: `informational` < `low` < `medium` < `high` < `critical`.

For OSV.dev advisories, DepGuard reads `database_specific.severity` or numeric CVSS base scores when provided. When an advisory omits a normalized severity label (common in some `PYSEC-*` records), DepGuard conservatively records `informational` with `severity_source: "unavailable"` instead of inventing a score.

## Verified Execution Output

### 1. Self-scan (`depguard scan . --secrets --weak-crypto --fail-on high`)

```text
DepGuard Security Scan Summary
------------------------------
Target: e:\DepGuard
Scanned files: 12
Dependencies checked: 0
Duration: 0.588s
Findings: total=0 (secrets=0, weak_crypto=0, vulnerabilities=0)
```

### 2. Synthetic fixtures (`depguard scan examples --secrets --weak-crypto --no-ignore --fail-on high`)

```text
DepGuard Security Scan Summary
------------------------------
Target: e:\DepGuard\examples
Scanned files: 1
Dependencies checked: 0
Duration: 0.009s
Findings: total=4 (secrets=2, weak_crypto=2, vulnerabilities=0)

Secret Findings:
  [HIGH] SEC005 vulnerable_example.py:10 (confidence=medium) sk_f...333 (redacted, len=31)
         Potential hardcoded API key, access token, or secret key assignment.
  [HIGH] SEC004 vulnerable_example.py:13 (confidence=high) postgresql://demo_user:***@db.example.test:5432/demo
         Database connection string containing embedded credentials.

Weak Cryptography Findings:
  [MEDIUM] CRYPTO001 vulnerable_example.py:17 (confidence=medium) hashlib.md5(
         ...
  [MEDIUM] CRYPTO002 vulnerable_example.py:20 (confidence=medium) hashlib.sha1(
         ...
```

(Exit code: `1`.)

### 3. Live OSV.dev API (`depguard dependencies examples/requirements.txt --no-cache --json examples/sample_report.json`)

- Queried `POST https://api.osv.dev/v1/querybatch` (`HTTP/1.1 200 OK`) for `requests==2.19.0` and `urllib3==1.24.1`.
- Fetched 36 real advisory details (`GET /v1/vulns/...`, all `HTTP/1.1 200 OK`) in **16.234s**.
- Reported `total=36` vulnerabilities (exit code `1`) and saved the full output to [examples/sample_report.json](examples/sample_report.json).

## Running Tests

```powershell
# Normal offline test suite (mocked OSV responses)
python -m pytest

# Include optional live OSV.dev integration test
$env:DEPGUARD_RUN_LIVE_OSV="1"; python -m pytest -m integration
```

Latest offline test run: `20 passed, 1 skipped in 0.72s`.

## GitHub Actions Integration

See [`.github/workflows/security.yml`](.github/workflows/security.yml). It runs on every `push` and `pull_request` to `main`, installs DepGuard across Python 3.11–3.13, executes `pytest`, and runs `depguard scan . --secrets --weak-crypto --fail-on high`.

## Limitations & False Positives

- Regex-based secret scanning cannot match every provider format and may flag synthetic values not excluded by `.depguardignore` or placeholder rules.
- Python/TOML dependency parsing currently checks **exact pins (`==`)**; range constraints like `>=` or `^` are skipped to avoid fabricating affected-version matches.
- `PYSEC-*` advisories that only provide CVSS vector strings (not numeric scores or `database_specific.severity`) are labeled `informational` with `severity_source: "unavailable"`.
- Weak-crypto detection skips single-line comments, but multi-line docstrings and block comments may still trigger matches.
- Only lines shorter than 4,000 characters are scanned to prevent regex backtracking on minified assets.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md) for additional details.
