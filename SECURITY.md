# Security Policy

## Scope & Privacy

- DepGuard is a **defensive, read-only** static and dependency scanner.
- **No source code, file paths, or detected secret values are sent to OSV.dev** or any external service. Only package names, versions, and ecosystems (`PyPI`, `npm`) are transmitted during dependency checks.
- Detected secrets are always redacted before being written to terminal output or JSON reports.

## Reporting Vulnerabilities

If you discover a security issue in DepGuard (for example, a secret-redaction bypass or unsafe path handling), please open a private security advisory on GitHub at https://github.com/AravKotwal18/Dep-Guard/security/advisories rather than posting exploit details publicly.

## Fixture Policy

All tokens, passwords, and connection strings inside `examples/` and `tests/` are strictly synthetic non-production fixtures. Never commit real credentials to this repository.
