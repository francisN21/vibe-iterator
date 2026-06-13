"""Tests for scan trace evidence models."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from vibe_iterator.evidence import redact_value as package_redact_value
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


def test_scan_trace_event_redacts_target_url_query_and_fragment_secrets() -> None:
    event = ScanTraceEvent(
        scanner="auth_check",
        check_name="OAuth callback",
        check_family="auth",
        target="callback",
        target_url=(
            "https://app.example.test/callback?next=/home&access_token=query-secret"
            "#token=fragment-secret&state=keep"
        ),
        status=TraceStatus.FAILED,
        security_expectation="OAuth secrets are not stored in trace URLs.",
        common_exploit="Replay callback tokens from trace evidence.",
        observed_behavior="Callback URL included OAuth tokens.",
        verdict_reason="Sensitive URL parameters were captured.",
        recommendation="Avoid recording URL token values.",
    )

    assert event.to_dict()["target_url"] == (
        "https://app.example.test/callback?next=%2Fhome&access_token=%5BREDACTED%5D"
        "#token=%5BREDACTED%5D&state=keep"
    )


def test_trace_action_request_url_redacts_sensitive_parameters() -> None:
    action = TraceAction(
        label="Fetch profile",
        request={
            "url": (
                "https://api.example.test/rest/v1/profiles?select=id&apikey=service-secret"
                "#access_token=fragment-secret&view=full"
            )
        },
    )

    assert action.to_dict()["request"]["url"] == (
        "https://api.example.test/rest/v1/profiles?select=id&apikey=%5BREDACTED%5D"
        "#access_token=%5BREDACTED%5D&view=full"
    )


def test_malformed_url_like_strings_do_not_raise_during_redaction() -> None:
    malformed = "http://[::1"
    action = TraceAction(label="Capture malformed URL", request={"url": malformed})

    assert redact_value(malformed) == malformed
    assert action.to_dict()["request"]["url"] == malformed


def test_malformed_url_like_strings_redact_sensitive_params() -> None:
    malformed = "http://[::1?access_token=secret&state=ok#code=oauth-secret"
    action = TraceAction(label="Capture malformed URL", request={"url": malformed})

    assert redact_value(malformed) == (
        "http://[::1?access_token=[REDACTED]&state=ok#code=[REDACTED]"
    )
    assert action.to_dict()["request"]["url"] == (
        "http://[::1?access_token=[REDACTED]&state=ok#code=[REDACTED]"
    )


def test_trace_action_serializes_unknown_objects_to_json_safe_values() -> None:
    action = TraceAction(label="Capture path", request={"path": Path("x")})

    row = action.to_dict()

    assert row["request"]["path"] == "x"
    assert json.loads(json.dumps(row))["request"]["path"] == "x"


def test_trace_action_serializes_plain_objects_deterministically() -> None:
    class CustomProbe:
        pass

    action = TraceAction(label="Capture object", request={"object": CustomProbe()})

    row = action.to_dict()

    assert row["request"]["object"] == (
        "tests.test_evidence.test_trace."
        "test_trace_action_serializes_plain_objects_deterministically.<locals>.CustomProbe"
    )
    assert " object at 0x" not in row["request"]["object"]
    assert json.loads(json.dumps(row))["request"]["object"] == row["request"]["object"]


def test_redact_value_serializes_plain_objects_deterministically() -> None:
    class CustomProbe:
        pass

    row = redact_value({"object": CustomProbe()})

    assert row["object"] == (
        "tests.test_evidence.test_trace."
        "test_redact_value_serializes_plain_objects_deterministically.<locals>.CustomProbe"
    )
    assert " object at 0x" not in row["object"]
    assert json.loads(json.dumps(row))["object"] == row["object"]


def test_evidence_package_exports_redact_value() -> None:
    assert package_redact_value({"password": "secret"}) == {"password": "[REDACTED]"}


def test_url_redaction_covers_oauth_and_supabase_parameters() -> None:
    value = (
        "https://app.example.test/callback?code=oauth-secret&state=ok"
        "&csrf=csrf-secret&supabase_service_key=service-secret"
        "&supabase_anon_key=anon-secret&view=full"
    )

    assert redact_value(value) == (
        "https://app.example.test/callback?code=%5BREDACTED%5D&state=ok"
        "&csrf=%5BREDACTED%5D&supabase_service_key=%5BREDACTED%5D"
        "&supabase_anon_key=%5BREDACTED%5D&view=full"
    )


def test_redact_value_masks_supabase_and_csrf_dict_keys() -> None:
    value = {
        "csrf": "csrf-secret",
        "supabase_service_key": "service-secret",
        "supabase_anon_key": "anon-secret",
        "safe": "visible",
    }

    assert redact_value(value) == {
        "csrf": "[REDACTED]",
        "supabase_service_key": "[REDACTED]",
        "supabase_anon_key": "[REDACTED]",
        "safe": "visible",
    }


def test_scan_trace_event_redacts_text_fields() -> None:
    event = ScanTraceEvent(
        scanner="auth_check",
        check_name="OAuth callback",
        check_family="auth",
        target="https://app.example.test/callback?code=oauth-secret&state=ok",
        status=TraceStatus.FAILED,
        security_expectation="Do not leak token=secret in logs.",
        common_exploit="Replay JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature",
        observed_behavior="Saw runner@example.com in response.",
        verdict_reason="supabase_service_key=service-secret was visible.",
        recommendation="Rotate supabase_anon_key=anon-secret.",
    )

    row = event.to_dict()

    assert row["target"] == "https://app.example.test/callback?code=%5BREDACTED%5D&state=ok"
    assert row["security_expectation"] == "Do not leak token=[REDACTED] in logs."
    assert row["common_exploit"] == "Replay JWT [REDACTED]"
    assert row["observed_behavior"] == "Saw r***@example.com in response."
    assert row["verdict_reason"] == "supabase_service_key=[REDACTED] was visible."
    assert row["recommendation"] == "Rotate supabase_anon_key=[REDACTED]."


def test_scan_trace_event_redacts_identity_text_fields() -> None:
    event = ScanTraceEvent(
        scanner="scanner token=secret",
        check_name="Check runner@example.com",
        check_family="Family code=oauth-secret",
        target="target",
        status=TraceStatus.PASSED,
        security_expectation="expectation",
        common_exploit="exploit",
        observed_behavior="behavior",
        verdict_reason="reason",
    )

    row = event.to_dict()

    assert row["scanner"] == "scanner token=[REDACTED]"
    assert row["check_name"] == "Check r***@example.com"
    assert row["check_family"] == "Family code=[REDACTED]"


def test_trace_action_redacts_label_and_note_text() -> None:
    action = TraceAction(
        label="Replay code=oauth-secret for runner@example.com",
        note="Observed supabase_service_key=service-secret and token=raw-token.",
    )

    row = action.to_dict()

    assert row["label"] == "Replay code=[REDACTED] for r***@example.com"
    assert row["note"] == "Observed supabase_service_key=[REDACTED] and token=[REDACTED]."


def test_redact_value_reredacts_dataclass_fields() -> None:
    @dataclass
    class Payload:
        password: str
        callback_url: str

    row = redact_value(
        Payload(
            password="secret",
            callback_url="https://app.example.test/callback?token=url-secret&state=ok",
        )
    )

    assert row == {
        "password": "[REDACTED]",
        "callback_url": (
            "https://app.example.test/callback?token=%5BREDACTED%5D&state=ok"
        ),
    }


def test_redact_value_reredacts_slotted_dataclass_fields() -> None:
    @dataclass(slots=True)
    class Payload:
        password: str
        callback_url: str

    row = redact_value(
        Payload(
            password="secret",
            callback_url="https://app.example.test/callback?token=url-secret&state=ok",
        )
    )

    assert row == {
        "password": "[REDACTED]",
        "callback_url": (
            "https://app.example.test/callback?token=%5BREDACTED%5D&state=ok"
        ),
    }


def test_redact_value_uses_deterministic_unknown_dict_keys() -> None:
    class CustomKey:
        pass

    row = redact_value({CustomKey(): "visible"})

    assert row == {
        "tests.test_evidence.test_trace."
        "test_redact_value_uses_deterministic_unknown_dict_keys.<locals>.CustomKey": "visible"
    }
    assert " object at 0x" not in next(iter(row))


def test_redact_value_redacts_secrets_embedded_in_dict_keys() -> None:
    row = redact_value({
        "https://app.example.test/callback?code=oauth-secret&state=ok": "visible",
        "runner@example.com": "email key",
    })

    assert row == {
        "https://app.example.test/callback?code=%5BREDACTED%5D&state=ok": "visible",
        "r***@example.com": "email key",
    }


def test_redact_value_covers_common_supabase_key_names() -> None:
    value = {
        "supabaseAnonKey": "sb_publishable_secret",
        "supabase_key": "sb_secret_key",
        "url": "https://app.example.test/?supabaseAnonKey=sb_publishable_secret&view=full",
        "text": "supabase_key=sb_secret_key.",
    }

    assert redact_value(value) == {
        "supabaseAnonKey": "[REDACTED]",
        "supabase_key": "[REDACTED]",
        "url": "https://app.example.test/?supabaseAnonKey=%5BREDACTED%5D&view=full",
        "text": "supabase_key=[REDACTED].",
    }


def test_redact_value_covers_supabase_service_role_key_names() -> None:
    value = {
        "serviceRoleKey": "service-role-secret",
        "supabaseServiceRoleKey": "service-role-secret",
        "service_role_key": "service-role-secret",
        "SUPABASE_SERVICE_ROLE_KEY": "service-role-secret",
        "url": (
            "https://app.example.test/?serviceRoleKey=service-role-secret"
            "&supabaseServiceRoleKey=service-role-secret&view=full"
        ),
        "text": "service_role_key=service-role-secret.",
    }

    assert redact_value(value) == {
        "serviceRoleKey": "[REDACTED]",
        "supabaseServiceRoleKey": "[REDACTED]",
        "service_role_key": "[REDACTED]",
        "SUPABASE_SERVICE_ROLE_KEY": "[REDACTED]",
        "url": (
            "https://app.example.test/?serviceRoleKey=%5BREDACTED%5D"
            "&supabaseServiceRoleKey=%5BREDACTED%5D&view=full"
        ),
        "text": "service_role_key=[REDACTED].",
    }


def test_redact_value_preserves_non_secret_code_words() -> None:
    assert redact_value({"status_code": 401, "error_code": "invalid_login"}) == {
        "status_code": 401,
        "error_code": "invalid_login",
    }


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
