"""Unit tests for OSV.dev client (mocked transport) plus optional live integration test."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest

from depguard.config import Severity
from depguard.models import DependencySpec
from depguard.osv_client import OsvClient


def test_osv_client_parses_batch_and_fetches_detail_with_cache(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.url.path == "/v1/querybatch":
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-1234-5678-9012"}]}]},
            )
        if request.url.path == "/v1/vulns/GHSA-1234-5678-9012":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-1234-5678-9012",
                    "summary": "Example vulnerability summary",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "requests", "ecosystem": "PyPI"},
                            "ranges": [
                                {"events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}
                            ],
                        }
                    ],
                    "references": [{"url": "https://osv.dev/vulnerability/GHSA-1234-5678-9012"}],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    deps = [DependencySpec("requests", "2.28.0", "PyPI", "requirements.txt")]
    client = OsvClient(cache_dir=tmp_path / "cache", transport=transport)

    findings, errors = client.query_dependencies(deps)
    assert errors == []
    assert len(findings) == 1
    assert findings[0].vuln_id == "GHSA-1234-5678-9012"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].affected_ranges == ["introduced:0, fixed:2.31.0"]
    assert len(calls) == 2

    # Second call should hit local cache with zero additional HTTP requests.
    findings2, errors2 = client.query_dependencies(deps)
    assert errors2 == []
    assert len(findings2) == 1
    assert len(calls) == 2


def test_osv_client_handles_empty_results() -> None:
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"results": [{"vulns": []}]})
    )
    client = OsvClient(transport=transport)
    findings, errors = client.query_dependencies(
        [DependencySpec("pytest", "8.2.0", "PyPI", "requirements.txt")]
    )
    assert findings == []
    assert errors == []


def test_osv_client_handles_timeout_and_http_errors() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    client_timeout = OsvClient(max_retries=0, transport=httpx.MockTransport(timeout_handler))
    findings, errors = client_timeout.query_dependencies(
        [DependencySpec("requests", "2.28.0", "PyPI", "requirements.txt")]
    )
    assert findings == []
    assert len(errors) == 1
    assert "Network error" in errors[0]

    def http_500_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    client_500 = OsvClient(max_retries=0, transport=httpx.MockTransport(http_500_handler))
    _, errors_500 = client_500.query_dependencies(
        [DependencySpec("requests", "2.28.0", "PyPI", "requirements.txt")]
    )
    assert len(errors_500) == 1
    assert "HTTP 500" in errors_500[0]


def test_osv_client_handles_malformed_response() -> None:
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"unexpected": "shape"})
    )
    client = OsvClient(transport=transport)
    findings, errors = client.query_dependencies(
        [DependencySpec("requests", "2.28.0", "PyPI", "requirements.txt")]
    )
    assert findings == []
    assert len(errors) == 1
    assert "missing 'results'" in errors[0]


@pytest.mark.integration
@pytest.mark.skipif(
    os.getenv("DEPGUARD_RUN_LIVE_OSV") != "1",
    reason="Set DEPGUARD_RUN_LIVE_OSV=1 to run live OSV.dev integration test.",
)
def test_osv_client_live_api() -> None:
    client = OsvClient()
    findings, errors = client.query_dependencies(
        [DependencySpec("requests", "2.19.0", "PyPI", "requirements.txt")]
    )
    assert errors == []
    assert any(f.vuln_id for f in findings)
