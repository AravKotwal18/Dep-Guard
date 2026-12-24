# DepGuard Architecture

```text
                       ┌──────────────────┐
                       │     cli.py       │
                       └────────┬─────────┘
             ┌──────────────────┼──────────────────┐
             ▼                  ▼                  ▼
      ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
      │  scanner.py │    │dependency.py│    │ reporter.py │
      └──────┬──────┘    └──────┬──────┘    └─────────────┘
             │                  │                  ▲
   ┌─────────┼─────────┐        ▼                  │
   ▼         ▼         ▼ ┌─────────────┐           │
patterns  redaction  ignore osv_client.py ─────────┘
```

## Module Responsibilities

- `config.py`: `Severity` enum with deterministic ranking, `DepGuardConfig` loaded from `DEPGUARD_*` environment variables, and logging setup.
- `models.py`: Immutable dataclasses (`SourceFinding`, `DependencySpec`, `VulnerabilityFinding`) and `ScanReport` aggregation + JSON serialization.
- `patterns.py`: Compiled regex rules for secrets (`SEC001`–`SEC007`), weak crypto (`CRYPTO001`–`CRYPTO003`), and placeholder filters.
- `redaction.py`: Safe masking for tokens, passwords, PEM headers, and database connection URLs.
- `ignore.py`: Default generated directory exclusions and `.depguardignore` glob matcher.
- `scanner.py`: Recursive file walker, comment awareness, `env_files_only` scoping, line-length guard, and deduplication.
- `dependency.py`: Manifest/lockfile parsers for `requirements.txt`, `pyproject.toml`, `package-lock.json` (v1/v2/v3), and `Pipfile.lock`.
- `osv_client.py`: `httpx`-based OSV.dev client using `POST /v1/querybatch` and `GET /v1/vulns/{id}`, local TTL cache, bounded retries, and conservative severity mapping.
- `reporter.py`: ANSI-colored terminal summary (TTY-aware) and JSON report writer.
- `cli.py`: `argparse` entrypoint implementing `scan` and `dependencies` with exit codes `0`, `1`, and `2`.
