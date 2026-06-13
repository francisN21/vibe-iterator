"""Tests for scan trace fields on ScanResult serialization."""

from __future__ import annotations

from vibe_iterator.engine.runner import ScanResult
from vibe_iterator.evidence.trace import TraceRecorder, TraceStatus
from vibe_iterator.history import serialize_result


def test_scan_result_serializes_trace_events_summary_and_timing_profile() -> None:
    recorder = TraceRecorder()
    recorder.record(
        scanner="auth_check",
        check_name="session cookie flags",
        check_family="auth",
        target="session cookie",
        target_url="http://localhost:3000/dashboard",
        status=TraceStatus.FAILED,
        security_expectation="Session cookies should be HttpOnly and Secure.",
        common_exploit="Client-side script steals a readable session cookie.",
        observed_behavior="Session cookie was readable from client-side storage.",
        verdict_reason="The expected cookie flags were not present.",
        recommendation="Set HttpOnly and Secure flags on session cookies.",
        finding_id="finding-1",
    )
    timing_profile = {
        "profile": "balanced",
        "page_load_wait_seconds": 3.0,
        "between_pages_seconds": 1.0,
        "between_scanners_seconds": 1.0,
        "between_active_probes_ms": 500,
        "request_timeout_seconds": 8.0,
        "capture_network_idle_seconds": 2.0,
    }

    result = ScanResult(
        scan_id="scan-1",
        stage="pre-deploy",
        target="http://localhost:3000",
        status="completed",
        started_at="2026-01-01T00:00:00+00:00",
        completed_at="2026-01-01T00:01:00+00:00",
        findings=[],
        scanner_results=[],
        finding_marks=[],
        score=100,
        score_grade="A",
        duration_seconds=60.0,
        pages_crawled=[],
        requests_captured={"total": 0},
        stack_detected="custom",
        stack_detection_source="manual",
        second_account_used=False,
        scanner_overrides_applied=None,
        trace_events=recorder.to_list(),
        trace_summary=recorder.summary(),
        timing_profile=timing_profile,
    )

    serialized = serialize_result(result)

    assert serialized["trace_events"] == recorder.to_list()
    assert serialized["trace_summary"] == {
        "total": 1,
        "failed": 1,
        "passed": 0,
        "skipped": 0,
        "inconclusive": 0,
        "error": 0,
    }
    assert serialized["timing_profile"] == timing_profile
