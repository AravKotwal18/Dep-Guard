"""Command-line interface for DepGuard."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from depguard.config import DepGuardConfig, Severity, configure_logging
from depguard.dependency import discover_and_parse_dependencies, parse_dependency_file
from depguard.models import ScanReport
from depguard.osv_client import OsvClient
from depguard.patterns import ALL_RULES, SECRET_RULES, WEAK_CRYPTO_RULES
from depguard.reporter import render_terminal_report, write_json_report
from depguard.scanner import scan_repository


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_parser(config: DepGuardConfig) -> argparse.ArgumentParser:
    """Build top-level DepGuard CLI parser."""
    parser = argparse.ArgumentParser(
        prog="depguard",
        description="DepGuard: Scan repositories for hardcoded secrets, weak crypto, and vulnerable dependencies.",
    )
    parser.add_argument(
        "--log-level",
        default=config.log_level,
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity level.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser(
        "scan", help="Scan a repository for secrets, weak crypto, and/or dependencies."
    )
    scan_cmd.add_argument("target", type=Path, help="Repository directory or file to scan.")
    scan_cmd.add_argument(
        "--secrets",
        action="store_true",
        help="Scan only for hardcoded secrets.",
    )
    scan_cmd.add_argument(
        "--weak-crypto",
        action="store_true",
        help="Scan only for weak cryptographic algorithm usage.",
    )
    scan_cmd.add_argument(
        "--dependencies",
        action="store_true",
        help="Scan only dependency manifests against OSV.dev.",
    )
    scan_cmd.add_argument(
        "--json",
        dest="json_output",
        type=Path,
        default=None,
        help="Write structured JSON report to this path.",
    )
    scan_cmd.add_argument(
        "--fail-on",
        default=config.fail_on.value,
        help=f"Exit with code 1 when findings meet or exceed this severity (default: {config.fail_on.value}).",
    )
    scan_cmd.add_argument(
        "--no-ignore",
        action="store_true",
        help="Ignore .depguardignore rules during scanning.",
    )
    scan_cmd.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable local OSV.dev response caching.",
    )

    deps_cmd = subparsers.add_parser(
        "dependencies", help="Check a specific dependency manifest file against OSV.dev."
    )
    deps_cmd.add_argument("manifest", type=Path, help="Path to requirements.txt / pyproject.toml / lockfile.")
    deps_cmd.add_argument("--json", dest="json_output", type=Path, default=None)
    deps_cmd.add_argument("--fail-on", default=config.fail_on.value)
    deps_cmd.add_argument("--no-cache", action="store_true")

    return parser


def _execute_scan(
    target: Path,
    *,
    config: DepGuardConfig,
    scan_secrets: bool,
    scan_weak_crypto: bool,
    scan_deps: bool,
    respect_ignore: bool,
    use_cache: bool,
) -> ScanReport:
    t0 = time.perf_counter()
    report = ScanReport(
        target_path=str(target),
        generated_at_utc=_utc_now_iso(),
    )

    if scan_secrets or scan_weak_crypto:
        if scan_secrets and scan_weak_crypto:
            rules = ALL_RULES
        elif scan_secrets:
            rules = SECRET_RULES
        else:
            rules = WEAK_CRYPTO_RULES
        scanned_files, source_findings = scan_repository(
            target, config=config, rules=rules, respect_ignore=respect_ignore
        )
        report.scanned_files = scanned_files
        report.source_findings.extend(source_findings)

    if scan_deps:
        deps = (
            parse_dependency_file(target)
            if target.is_file()
            else discover_and_parse_dependencies(target, respect_ignore=respect_ignore)
        )
        report.dependencies_checked = len(deps)
        if deps:
            client = OsvClient(
                api_url=config.osv_api_url,
                timeout_seconds=config.osv_timeout_seconds,
                max_retries=config.osv_max_retries,
                batch_size=config.osv_batch_size,
                cache_dir=config.cache_dir if use_cache else None,
                cache_ttl_seconds=config.cache_ttl_seconds if use_cache else 0,
            )
            vulns, errors = client.query_dependencies(deps)
            report.vulnerability_findings.extend(vulns)
            report.errors.extend(errors)

    report.duration_seconds = time.perf_counter() - t0
    return report


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning: 0=clean, 1=threshold exceeded, 2=execution error."""
    try:
        config = DepGuardConfig.from_env()
        parser = build_parser(config)
        args = parser.parse_args(argv)
        configure_logging(args.log_level)

        threshold = Severity.from_str(args.fail_on)

        if args.command == "scan":
            explicit_mode = args.secrets or args.weak_crypto or args.dependencies
            if explicit_mode:
                do_secrets = args.secrets
                do_crypto = args.weak_crypto
                do_deps = args.dependencies
            else:
                do_secrets = True
                do_crypto = True
                do_deps = True

            report = _execute_scan(
                args.target,
                config=config,
                scan_secrets=do_secrets,
                scan_weak_crypto=do_crypto,
                scan_deps=do_deps,
                respect_ignore=not args.no_ignore,
                use_cache=not args.no_cache,
            )
        elif args.command == "dependencies":
            report = _execute_scan(
                args.manifest,
                config=config,
                scan_secrets=False,
                scan_weak_crypto=False,
                scan_deps=True,
                respect_ignore=True,
                use_cache=not args.no_cache,
            )
        else:
            return 2

        sys.stdout.write(render_terminal_report(report, stream=sys.stdout))
        if args.json_output is not None:
            saved = write_json_report(report, args.json_output)
            sys.stdout.write(f"JSON report written to: {saved}\n")

        return 1 if report.exceeds_threshold(threshold) else 0
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    except Exception as exc:  # pragma: no cover - defensive top-level handler
        sys.stderr.write(f"Unexpected error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
