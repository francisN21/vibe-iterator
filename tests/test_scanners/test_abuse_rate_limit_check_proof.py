"""abuse_rate_limit_check proof tests with real HTTP against VulnerableApp."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tests.fixtures.vulnerable_app.app import VulnerableApp
from vibe_iterator.api_inventory import ApiEndpoint, ApiInventory, ApiParameter
from vibe_iterator.config import AbuseRateLimitConfig
from vibe_iterator.evidence.trace import TraceRecorder
from vibe_iterator.scanners.abuse_rate_limit_check import Scanner


@pytest.fixture(scope="function")
def vuln_app():
    with VulnerableApp() as app:
        yield app


def _config(base_url: str) -> SimpleNamespace:
    return SimpleNamespace(
        target=base_url,
        base_url=base_url,
        backend_url=None,
        stack=SimpleNamespace(backend="custom"),
        scan_timing=SimpleNamespace(between_active_probes_ms=0, request_timeout_seconds=1),
        abuse_rate_limit=AbuseRateLimitConfig(mode="balanced"),
    )


def _endpoint(base_url: str, path: str, tags: list[str]) -> ApiEndpoint:
    return ApiEndpoint(
        method="POST",
        url=f"{base_url}{path}",
        origin=base_url,
        path=path,
        normalized_path=path,
        status_codes=[200],
        content_types=["application/json"],
        request_content_types=["application/json"],
        parameters=[ApiParameter(name="email", location="body", confidence="confirmed")],
        sources=["proof-fixture"],
        risk_tags=tags,
        confidence="confirmed",
    )


def _inventory(base_url: str, endpoint: ApiEndpoint) -> ApiInventory:
    return ApiInventory(
        generated_at="proof",
        mode="auto",
        resolved_mode="safe",
        target=base_url,
        endpoints=[endpoint],
        summary={"endpoints": 1},
    )


def _run(vuln_app: VulnerableApp, path: str, tags: list[str]) -> tuple[list, TraceRecorder]:
    recorder = TraceRecorder()
    endpoint = _endpoint(vuln_app.base_url, path, tags)
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(vuln_app.base_url, endpoint), "trace_recorder": recorder},
        config=_config(vuln_app.base_url),
    )
    return findings, recorder


def test_signup_open_proves_rotating_email_signup_flood(vuln_app: VulnerableApp) -> None:
    findings, _recorder = _run(
        vuln_app,
        "/api/abuse/signup-open",
        ["auth", "signup", "email_sending", "state_changing"],
    )

    assert len(findings) == 1
    evidence = findings[0].evidence
    assert evidence["abuse_flow"] == "signup_flood"
    assert evidence["accepted_attempts"] == 5


def test_signup_rate_limited_produces_no_finding_and_passed_trace(vuln_app: VulnerableApp) -> None:
    findings, recorder = _run(
        vuln_app,
        "/api/abuse/signup-rate-limited",
        ["auth", "signup", "email_sending", "state_changing"],
    )

    assert findings == []
    assert any(event["status"] == "passed" for event in recorder.to_list())


def test_contact_open_proves_rotating_email_contact_form_flood(vuln_app: VulnerableApp) -> None:
    findings, _recorder = _run(
        vuln_app,
        "/api/abuse/contact-open",
        ["contact", "lead", "email_sending", "state_changing"],
    )

    assert len(findings) == 1
    evidence = findings[0].evidence
    assert evidence["abuse_flow"] == "contact_form_flood"
    assert evidence["accepted_attempts"] == 5


def test_contact_rate_limited_produces_no_finding(vuln_app: VulnerableApp) -> None:
    findings, _recorder = _run(
        vuln_app,
        "/api/abuse/contact-rate-limited",
        ["contact", "lead", "email_sending", "state_changing"],
    )

    assert findings == []
