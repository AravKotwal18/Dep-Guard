# Changelog

All notable changes to DepGuard are documented in this file.

## 1.0.0 — 2026-12-24

- Initial release of DepGuard:
  - Recursive secret scanning (`SEC001`–`SEC007`) with placeholder exclusion and mandatory redaction.
  - `.depguardignore` support and default generated-directory exclusions.
  - Weak cryptography detection (`CRYPTO001`–`CRYPTO003`) for MD5, SHA-1, DES, RC4, and AES/ECB with comment skipping.
  - Dependency manifest parsers for `requirements.txt`, `pyproject.toml`, `package-lock.json` (v1/v2/v3), and `Pipfile.lock`.
  - Live OSV.dev integration (`POST /v1/querybatch` + `GET /v1/vulns/{id}`) with local TTL caching, retries, and conservative severity mapping.
  - CLI (`scan`, `dependencies`), colored terminal summaries, JSON reports, and exit codes `0/1/2`.
  - Scoped `SEC007` strictly to `.env*` files to prevent duplicate findings in Python/JS source code.
  - Automated pytest suite (20 offline unit tests + optional live OSV integration test) and GitHub Actions CI workflow.
