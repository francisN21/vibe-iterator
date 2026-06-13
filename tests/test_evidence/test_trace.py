"""Tests for scan trace evidence models."""

from __future__ import annotations

from vibe_iterator.evidence.trace import (
    ScanTraceEvent,
    TraceAction,
    TraceRecorder,
    TraceStatus,
    redact_value,
)


def test_scan_trace_event_serializes_json_and_redacts_request_password() -> None:
    event = ScanTraceEvent(
        scanner="auth_check",
        check_name="Login replay",
        check_family="auth",
        target="login form",
        status=TraceStatus.FAILED,
        security_expectation="Passwords are never exposed in trace evidence.",
        common_exploit="Capture credentials from request logs.",
        observed_behavior="Login request included credentials.",
        verdict_reason="Request password was submitted to the endpoint.",
        recommendation="Avoid logging request credentials.",
        actions=[
            TraceAction(
                label="Submit login",
                request={
                    "method": "POST",
                    "json": {
                        "email": "runner@example.com",
                        "password": "super-secret",
                    },
                },
                response={
                    "status": 200,
                    "json": {
                        "ok": True,
                        "role": "user",
                    },
                },
                duration_ms=42.5,
                note="Captured request and response JSON.",
            )
        ],
    )

    row = event.to_dict()

    assert row["status"] == "failed"
    assert row["actions"][0]["request"]["json"]["email"] == "r***@example.com"
    assert row["actions"][0]["request"]["json"]["password"] == "[REDACTED]"
    assert row["actions"][0]["response"]["json"] == {"ok": True, "role": "user"}


def test_passed_trace_events_do_not_keep_recommendation() -> None:
    event = ScanTraceEvent(
        scanner="rls_bypass",
        check_name="Other tenant read",
        check_family="rls",
        target="profiles",
        status=TraceStatus.PASSED,
        security_expectation="Users cannot read other tenants.",
        common_exploit="Swap tenant identifiers.",
        observed_behavior="The request was denied.",
        verdict_reason="The endpoint returned 403.",
        recommendation="Enable RLS.",
    )

    assert event.to_dict()["recommendation"] is None


def test_trace_recorder_summary_counts_statuses() -> None:
    recorder = TraceRecorder()

    for status in (
        TraceStatus.FAILED,
        TraceStatus.FAILED,
        TraceStatus.PASSED,
        TraceStatus.SKIPPED,
        TraceStatus.INCONCLUSIVE,
        TraceStatus.ERROR,
    ):
        recorder.record(
            scanner="scanner",
            check_name=f"{status.value} check",
            check_family="family",
            target="target",
            status=status,
            security_expectation="expectation",
            common_exploit="exploit",
            observed_behavior="behavior",
            verdict_reason="reason",
        )

    assert recorder.summary() == {
        "total": 6,
        "failed": 2,
        "passed": 1,
        "skipped": 1,
        "inconclusive": 1,
        "error": 1,
    }


def test_redact_value_masks_sensitive_values_and_preserves_safe_values() -> None:
    value = {
        "Authorization": "Bearer abc.def.ghi",
        "cookie": "session=abc",
        "api_key": "sk_test_123",
        "email": "runner@example.com",
        "profile": {
            "name": "Runner",
            "roles": ["user", "tester"],
            "nested_token": "safe-looking-value",
        },
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature",
    }

    assert redact_value(value) == {
        "Authorization": "[REDACTED]",
        "cookie": "[REDACTED]",
        "api_key": "[REDACTED]",
        "email": "r***@example.com",
        "profile": {
            "name": "Runner",
            "roles": ["user", "tester"],
            "nested_token": "[REDACTED]",
        },
        "jwt": "[REDACTED]",
    }
