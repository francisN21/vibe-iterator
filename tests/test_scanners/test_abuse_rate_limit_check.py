"""Unit tests for the rotating-email abuse rate limit scanner."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from vibe_iterator.api_inventory import ApiEndpoint, ApiInventory, ApiParameter
from vibe_iterator.config import AbuseRateLimitConfig
from vibe_iterator.evidence.trace import TraceRecorder
from vibe_iterator.scanners.abuse_rate_limit_check import Scanner
from vibe_iterator.scanners.base import Severity


def _config(
    abuse: AbuseRateLimitConfig | None = None,
    *,
    target: str = "http://localhost:3000",
) -> SimpleNamespace:
    return SimpleNamespace(
        target=target,
        backend_url=None,
        test_email="real-user@example.com",
        stack=SimpleNamespace(backend="custom"),
        scan_timing=SimpleNamespace(between_active_probes_ms=0, request_timeout_seconds=1),
        abuse_rate_limit=abuse or AbuseRateLimitConfig(mode="balanced"),
    )


def _endpoint(
    path: str,
    *,
    risk_tags: list[str],
    parameters: list[ApiParameter] | None = None,
    confidence: str = "confirmed",
    method: str = "POST",
) -> ApiEndpoint:
    return ApiEndpoint(
        method=method,
        url=f"http://localhost:3000{path}",
        origin="http://localhost:3000",
        path=path,
        normalized_path=path,
        status_codes=[200],
        content_types=["application/json"],
        request_content_types=["application/json"],
        parameters=parameters or [],
        sources=["network"],
        risk_tags=risk_tags,
        confidence=confidence,
    )


def _inventory(*endpoints: ApiEndpoint) -> ApiInventory:
    return ApiInventory(
        generated_at="now",
        mode="auto",
        resolved_mode="safe",
        target="http://localhost:3000",
        endpoints=list(endpoints),
        summary={"endpoints": len(endpoints)},
    )


def _run_with_responses(
    monkeypatch: pytest.MonkeyPatch,
    *,
    endpoint: ApiEndpoint,
    responses: list[tuple[int, dict[str, str], str]],
    abuse: AbuseRateLimitConfig | None = None,
    recorder: TraceRecorder | None = None,
) -> tuple[list, list[dict]]:
    calls: list[dict] = []

    def fake_post_json(url: str, payload: dict, headers: dict, timeout: float):
        calls.append({"url": url, "payload": payload, "headers": headers, "timeout": timeout})
        index = len(calls) - 1
        return responses[min(index, len(responses) - 1)]

    monkeypatch.setattr(
        "vibe_iterator.scanners.abuse_rate_limit_check._post_json",
        fake_post_json,
    )
    trace_recorder = recorder or TraceRecorder()
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(endpoint), "trace_recorder": trace_recorder},
        config=_config(abuse),
    )
    return findings, calls


def test_metadata() -> None:
    scanner = Scanner()

    assert scanner.name == "abuse_rate_limit_check"
    assert scanner.category == "Abuse Prevention"
    assert scanner.stages == ["pre-deploy", "post-deploy"]
    assert scanner.requires_stack == ["any"]
    assert scanner.requires_second_account is False


def test_off_mode_records_skipped_trace_and_sends_no_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    post_json = MagicMock()
    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", post_json)
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={
            "api_inventory": _inventory(
                _endpoint(
                    "/api/auth/signup",
                    risk_tags=["state_changing", "signup", "email_sending"],
                )
            ),
            "trace_recorder": recorder,
        },
        config=_config(AbuseRateLimitConfig(mode="off")),
    )

    assert findings == []
    post_json.assert_not_called()
    events = recorder.to_list()
    assert len(events) == 1
    assert events[0]["status"] == "skipped"
    assert events[0]["scanner"] == "abuse_rate_limit_check"


def test_balanced_signup_candidate_reports_rotating_email_abuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = TraceRecorder()

    findings, calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint(
            "/api/auth/signup",
            risk_tags=["state_changing", "signup", "email_sending"],
        ),
        responses=[(201, {}, '{"success": true, "created": true}')],
        recorder=recorder,
    )

    assert len(findings) == 1
    finding = findings[0]
    evidence = finding.evidence
    emails = [call["payload"]["email"] for call in calls]
    assert len(calls) == 5
    assert len(set(emails)) == 5
    assert all(email.startswith("vi-abuse-") for email in emails)
    assert "real-user@example.com" not in emails
    assert finding.severity == Severity.MEDIUM
    assert evidence["proof_quality"] == "rotating_email_abuse_accepted"
    assert evidence["abuse_flow"] == "signup_flood"
    assert evidence["mode"] == "balanced"
    assert evidence["attempts_sent"] == 5
    assert evidence["unique_emails_used"] == 5
    assert evidence["sample_request"] == {
        "method": "POST",
        "url": "http://localhost:3000/api/auth/signup",
        "json_shape": ["email", "password", "name"],
    }
    assert evidence["sample_response"] == {
        "status": 201,
        "json": {"success": True, "created": True},
    }
    assert evidence["attempts"][0]["email"] == "vi-abuse-redacted-1@vibe-iterator-test.invalid"
    assert all("vi-abuse-redacted-" in attempt["email"] for attempt in evidence["attempts"])
    assert not any(email in str(evidence) for email in emails)

    event = recorder.to_list()[0]
    assert event["status"] == "failed"
    assert event["finding_id"] == finding.id


def test_contact_429_with_retry_after_by_attempt_three_records_passed_trace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = TraceRecorder()

    findings, _calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint("/api/contact", risk_tags=["state_changing", "contact", "email_sending"]),
        responses=[
            (202, {}, '{"submitted": true}'),
            (202, {}, '{"submitted": true}'),
            (429, {"Retry-After": "60"}, '{"error": "too many requests"}'),
        ],
        recorder=recorder,
    )

    assert findings == []
    event = recorder.to_list()[0]
    assert event["status"] == "passed"
    assert "Retry-After" in event["observed_behavior"]


def test_challenge_captcha_or_cooldown_response_produces_no_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    findings, _calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint(
            "/api/auth/magic-link",
            risk_tags=["state_changing", "magic_link", "email_sending"],
        ),
        responses=[(200, {}, '{"error": "captcha challenge required"}')],
    )

    assert findings == []


def test_safe_mode_skips_needs_review_inventory_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    post_json = MagicMock()
    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", post_json)
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={
            "api_inventory": _inventory(
                _endpoint(
                    "/api/contact",
                    risk_tags=["state_changing", "contact", "email_sending"],
                    confidence="needs_review",
                )
            ),
            "trace_recorder": recorder,
        },
        config=_config(AbuseRateLimitConfig(mode="safe")),
    )

    assert findings == []
    post_json.assert_not_called()
    assert recorder.to_list()[0]["status"] == "skipped"


@pytest.mark.parametrize(
    ("flag", "endpoint", "tags"),
    [
        ("include_signup", "/api/auth/signup", ["state_changing", "signup", "email_sending"]),
        ("include_contact_forms", "/api/contact", ["state_changing", "contact", "email_sending"]),
        ("include_contact_forms", "/api/leads", ["state_changing", "lead", "email_sending"]),
        (
            "include_password_reset",
            "/api/auth/forgot-password",
            ["state_changing", "password_reset", "email_sending"],
        ),
        (
            "include_magic_link",
            "/api/auth/magic-link",
            ["state_changing", "magic_link", "email_sending"],
        ),
        (
            "include_verification_resend",
            "/api/auth/resend-verification",
            ["state_changing", "verification", "email_sending"],
        ),
    ],
)
def test_include_flags_skip_matching_flows(
    monkeypatch: pytest.MonkeyPatch,
    flag: str,
    endpoint: str,
    tags: list[str],
) -> None:
    post_json = MagicMock()
    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", post_json)
    abuse = replace(AbuseRateLimitConfig(mode="balanced"), **{flag: False})
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={
            "api_inventory": _inventory(_endpoint(endpoint, risk_tags=tags)),
            "trace_recorder": recorder,
        },
        config=_config(abuse),
    )

    assert findings == []
    post_json.assert_not_called()
    assert recorder.to_list()[0]["status"] == "skipped"


def test_http_and_body_ambiguity_records_inconclusive_without_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = TraceRecorder()

    findings, _calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint(
            "/api/auth/signup",
            risk_tags=["state_changing", "signup", "email_sending"],
        ),
        responses=[(200, {}, '{"ok": true}')],
        recorder=recorder,
    )

    assert findings == []
    assert recorder.to_list()[0]["status"] == "inconclusive"


def test_repeated_204_responses_are_inconclusive_without_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = TraceRecorder()

    findings, _calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint(
            "/api/auth/signup",
            risk_tags=["state_changing", "signup", "email_sending"],
        ),
        responses=[(204, {}, "")],
        recorder=recorder,
    )

    assert findings == []
    assert recorder.to_list()[0]["status"] == "inconclusive"


@pytest.mark.parametrize(
    "endpoint",
    [
        _endpoint("/api/support/ticket", risk_tags=[]),
        _endpoint("/api/auth/signup", risk_tags=[]),
    ],
)
def test_path_only_candidates_without_tags_or_parameters_are_skipped(
    monkeypatch: pytest.MonkeyPatch,
    endpoint: ApiEndpoint,
) -> None:
    post_json = MagicMock()
    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", post_json)
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(endpoint), "trace_recorder": recorder},
        config=_config(),
    )

    assert findings == []
    post_json.assert_not_called()
    assert recorder.to_list()[0]["status"] == "skipped"


def test_signup_path_with_body_email_parameter_is_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    findings, calls = _run_with_responses(
        monkeypatch,
        endpoint=_endpoint(
            "/api/auth/signup",
            risk_tags=[],
            parameters=[ApiParameter(name="email", location="body")],
        ),
        responses=[(201, {}, '{"success": true, "created": true}')],
    )

    assert len(calls) == 5
    assert len(findings) == 1
    assert findings[0].evidence["abuse_flow"] == "signup_flood"
