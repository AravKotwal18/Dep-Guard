"""OSV.dev vulnerability database client with caching, retries, and safe error handling.

Only package names, versions, and ecosystem identifiers are sent to OSV.dev.
Source code and detected secrets are never transmitted.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Sequence

import httpx

from depguard.config import Severity
from depguard.models import DependencySpec, VulnerabilityFinding

logger = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"


class OsvClientError(RuntimeError):
    """Raised when querying OSV.dev fails after retries or returns malformed data."""


def _map_osv_severity(vuln_data: dict[str, object]) -> tuple[Severity, str]:
    """Map OSV advisory metadata conservatively without inventing scores."""
    db_specific = vuln_data.get("database_specific")
    if isinstance(db_specific, dict):
        raw_sev = db_specific.get("severity")
        if isinstance(raw_sev, str):
            norm = raw_sev.strip().lower()
            if norm == "critical":
                return Severity.CRITICAL, "osv_database_specific"
            if norm == "high":
                return Severity.HIGH, "osv_database_specific"
            if norm in {"moderate", "medium"}:
                return Severity.MEDIUM, "osv_database_specific"
            if norm == "low":
                return Severity.LOW, "osv_database_specific"

    severities = vuln_data.get("severity")
    if isinstance(severities, list):
        for entry in severities:
            if not isinstance(entry, dict):
                continue
            score = entry.get("score")
            if isinstance(score, str):
                # If a numeric CVSS base score string is supplied directly.
                try:
                    numeric = float(score)
                except ValueError:
                    continue
                if numeric >= 9.0:
                    return Severity.CRITICAL, "cvss"
                if numeric >= 7.0:
                    return Severity.HIGH, "cvss"
                if numeric >= 4.0:
                    return Severity.MEDIUM, "cvss"
                if numeric > 0.0:
                    return Severity.LOW, "cvss"

    return Severity.INFORMATIONAL, "unavailable"


def _extract_affected_ranges(vuln_data: dict[str, object], pkg_name: str) -> list[str]:
    ranges_out: list[str] = []
    affected = vuln_data.get("affected")
    if not isinstance(affected, list):
        return ranges_out

    for item in affected:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if isinstance(pkg, dict) and str(pkg.get("name", "")).lower() != pkg_name.lower():
            continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for r in ranges:
            if not isinstance(r, dict):
                continue
            events = r.get("events")
            if not isinstance(events, list):
                continue
            parts = []
            for ev in events:
                if isinstance(ev, dict):
                    for key in ("introduced", "fixed", "last_affected"):
                        if key in ev:
                            parts.append(f"{key}:{ev[key]}")
            if parts:
                ranges_out.append(", ".join(parts))

    return ranges_out


def _extract_references(vuln_data: dict[str, object], *, limit: int = 5) -> list[str]:
    refs_out: list[str] = []
    refs = vuln_data.get("references")
    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                refs_out.append(ref["url"])
                if len(refs_out) >= limit:
                    break
    return refs_out


class OsvClient:
    """HTTP client for OSV.dev batch vulnerability queries with local JSON cache."""

    def __init__(
        self,
        *,
        api_url: str = OSV_BATCH_URL,
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        batch_size: int = 500,
        cache_dir: Path | None = None,
        cache_ttl_seconds: int = 3600,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_url = api_url
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.batch_size = max(1, batch_size)
        self.cache_dir = cache_dir
        self.cache_ttl_seconds = cache_ttl_seconds
        self._transport = transport

    def _cache_path(self, key: str) -> Path | None:
        if self.cache_dir is None or self.cache_ttl_seconds <= 0:
            return None
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, key: str) -> object | None:
        path = self._cache_path(key)
        if path is None or not path.is_file():
            return None
        try:
            age = time.time() - path.stat().st_mtime
            if age > self.cache_ttl_seconds:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Ignoring unreadable cache entry %s: %s", path, exc)
            return None

    def _write_cache(self, key: str, payload: object) -> None:
        path = self._cache_path(key)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload), encoding="utf-8")
        except OSError as exc:
            logger.debug("Could not write cache entry %s: %s", path, exc)

    def _request_with_retry(
        self, client: httpx.Client, method: str, url: str, *, json_body: dict | None = None
    ) -> dict[str, object]:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                if method == "POST":
                    response = client.post(url, json=json_body)
                else:
                    response = client.get(url)

                if response.status_code == 429 or response.status_code >= 500:
                    last_exc = OsvClientError(
                        f"OSV.dev returned HTTP {response.status_code}: {response.text[:200]}"
                    )
                    if attempt < self.max_retries:
                        time.sleep(0.5 * (attempt + 1))
                        continue
                    raise last_exc

                if response.status_code >= 400:
                    raise OsvClientError(
                        f"OSV.dev returned HTTP {response.status_code}: {response.text[:200]}"
                    )

                data = response.json()
                if not isinstance(data, dict):
                    raise OsvClientError("OSV.dev returned unexpected non-object JSON response.")
                return data
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise OsvClientError(f"Network error contacting OSV.dev: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise OsvClientError(f"Malformed JSON from OSV.dev: {exc}") from exc

        raise OsvClientError(f"Failed contacting OSV.dev: {last_exc}")

    def _fetch_vuln_detail(self, client: httpx.Client, vuln_id: str) -> dict[str, object]:
        cache_key = f"vuln:{vuln_id}"
        cached = self._read_cache(cache_key)
        if isinstance(cached, dict):
            return cached

        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id)
        try:
            detail = self._request_with_retry(client, "GET", url)
        except OsvClientError as exc:
            logger.warning("Could not fetch details for %s: %s", vuln_id, exc)
            return {"id": vuln_id}
        self._write_cache(cache_key, detail)
        return detail

    def query_dependencies(
        self, dependencies: Sequence[DependencySpec]
    ) -> tuple[list[VulnerabilityFinding], list[str]]:
        """Query OSV.dev in batches and return (findings, errors)."""
        if not dependencies:
            return [], []

        findings: list[VulnerabilityFinding] = []
        errors: list[str] = []
        seen: set[tuple[str, str, str, str]] = set()

        with httpx.Client(timeout=self.timeout_seconds, transport=self._transport) as client:
            for start in range(0, len(dependencies), self.batch_size):
                chunk = dependencies[start : start + self.batch_size]
                queries = [
                    {
                        "version": dep.version,
                        "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                    }
                    for dep in chunk
                ]
                cache_key = f"batch:{self.api_url}:{json.dumps(queries, sort_keys=True)}"
                payload = self._read_cache(cache_key)

                if payload is None:
                    try:
                        payload = self._request_with_retry(
                            client, "POST", self.api_url, json_body={"queries": queries}
                        )
                    except OsvClientError as exc:
                        errors.append(str(exc))
                        logger.error("OSV batch query failed: %s", exc)
                        continue
                    self._write_cache(cache_key, payload)

                if not isinstance(payload, dict):
                    errors.append("Malformed OSV.dev batch response payload.")
                    continue

                results = payload.get("results")
                if not isinstance(results, list):
                    errors.append("OSV.dev batch response missing 'results' list.")
                    continue

                for dep, result_entry in zip(chunk, results):
                    if not isinstance(result_entry, dict):
                        continue
                    vulns = result_entry.get("vulns")
                    if not isinstance(vulns, list):
                        continue
                    for vuln_stub in vulns:
                        if not isinstance(vuln_stub, dict):
                            continue
                        vuln_id = vuln_stub.get("id")
                        if not isinstance(vuln_id, str) or not vuln_id:
                            continue

                        # querybatch typically returns minimal stubs ({id, modified}); fetch details if needed.
                        vuln_data = vuln_stub
                        if "summary" not in vuln_data and "affected" not in vuln_data:
                            fetched = self._fetch_vuln_detail(client, vuln_id)
                            vuln_data = {**vuln_stub, **fetched}

                        severity, sev_source = _map_osv_severity(vuln_data)
                        summary = str(vuln_data.get("summary") or vuln_data.get("details") or "No summary provided.")
                        summary = summary.strip().splitlines()[0][:240]

                        finding = VulnerabilityFinding(
                            package_name=dep.name,
                            installed_version=dep.version,
                            ecosystem=dep.ecosystem,
                            source_file=dep.source_file,
                            vuln_id=vuln_id,
                            summary=summary,
                            severity=severity,
                            severity_source=sev_source,
                            affected_ranges=_extract_affected_ranges(vuln_data, dep.name),
                            references=_extract_references(vuln_data),
                        )
                        key = finding.dedup_key()
                        if key not in seen:
                            seen.add(key)
                            findings.append(finding)

        return findings, errors
