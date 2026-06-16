"""Tests for scan trace fields on ScanResult serialization."""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from vibe_iterator.api_inventory import ApiIntelligenceConfig
from vibe_iterator.engine.runner import ScanResult, ScanRunner, _ScopedTraceRecorder
from vibe_iterator.evidence.trace import TraceRecorder, TraceStatus
from vibe_iterator.history import serialize_result


class _FakeSession:
    def quit(self) -> None:
        pass


class _BlockingBackingRecorder:
    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.events: list[dict] = []

    def record(self, **kwargs):
        self.entered.set()
        self.release.wait(timeout=5)
        self.events.append(kwargs)
        return kwargs

    def add(self, event):
        self.events.append(event)
        return event


def _make_runner_config(scanners: list[str]) -> MagicMock:
    config = MagicMock()
    config.target = "http://localhost:3000"
    config.test_email = "test@example.com"
    config.test_password = "password"
    config.second_account_configured = False
    config.stack.backend = "supabase"
    config.stack.detection_source = "manually-configured"
    config.pages = ["/"]
    config.scanner_timeout_seconds = 60
    config.scanners_for_stage.return_value = scanners
    config.api_intelligence = ApiIntelligenceConfig(mode="safe")
    return config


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


def test_scoped_trace_recorder_deactivation_waits_for_inflight_record() -> None:
    backing = _BlockingBackingRecorder()
    recorder = _ScopedTraceRecorder(backing)

    record_thread = threading.Thread(
        target=lambda: recorder.record(
            scanner="slow_scanner",
            check_name="slow check",
        )
    )
    record_thread.start()
    assert backing.entered.wait(timeout=1)

    deactivated = threading.Event()
    deactivate_thread = threading.Thread(
        target=lambda: (recorder.deactivate(), deactivated.set())
    )
    deactivate_thread.start()

    assert not deactivated.wait(timeout=0.05)

    backing.release.set()
    record_thread.join(timeout=1)
    deactivate_thread.join(timeout=1)

    assert deactivated.is_set()
    assert backing.events == [{"scanner": "slow_scanner", "check_name": "slow check"}]
    assert recorder.record(scanner="late_scanner") is None
    assert backing.events == [{"scanner": "slow_scanner", "check_name": "slow check"}]


@pytest.mark.asyncio
async def test_runner_exposes_trace_recorder_to_scanners() -> None:
    class TraceAwareScanner:
        name = "trace_aware"
        category = "Trace"
        requires_stack = ["any"]
        requires_second_account = False

        def run(self, session, listeners, config):
            listeners["trace_recorder"].record(
                scanner=self.name,
                check_name="fixture check",
                check_family="test",
                target="fixture target",
                target_url=config.target,
                status=TraceStatus.PASSED,
                security_expectation="The runner exposes trace recording to scanners.",
                common_exploit="Missing trace context hides scanner proof steps.",
                observed_behavior="Scanner received and wrote to the trace recorder.",
                verdict_reason="Recorder was available in the listeners dictionary.",
            )
            return []

    events = []
    config = _make_runner_config(["trace_aware"])
    runner = ScanRunner(config, on_event=events.append, scan_id="trace-runner-test")
    scanner = TraceAwareScanner()
    session = _FakeSession()
    api_inventory = SimpleNamespace(endpoints=[], generated_at="2026-01-01T00:00:00+00:00")

    with patch("vibe_iterator.engine.runner._load_scanner", return_value=scanner), \
            patch("vibe_iterator.crawler.browser.launch", return_value=session), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=[]), \
            patch("vibe_iterator.listeners.network.NetworkListener.attach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.attach"), \
            patch("vibe_iterator.listeners.network.NetworkListener.summary", return_value={"total": 0}), \
            patch("vibe_iterator.listeners.network.NetworkListener.detach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.detach"), \
            patch("vibe_iterator.engine.runner.build_api_inventory", return_value=api_inventory):
        result = await runner.run("dev")

    trace_events = result.trace_events
    assert len(trace_events) == 1
    assert trace_events[0]["scanner"] == "trace_aware"
    assert trace_events[0]["status"] == "passed"
    assert result.trace_summary == {
        "total": 1,
        "failed": 0,
        "passed": 1,
        "skipped": 0,
        "inconclusive": 0,
        "error": 0,
    }

    emitted_trace_events = [event for event in events if event.type == "trace_event"]
    assert len(emitted_trace_events) == 1
    assert emitted_trace_events[0].data == trace_events[0]


@pytest.mark.asyncio
async def test_runner_syncs_trace_events_when_scanner_raises() -> None:
    class TraceThenRaiseScanner:
        name = "trace_then_raise"
        category = "Trace"
        requires_stack = ["any"]
        requires_second_account = False

        def run(self, session, listeners, config):
            listeners["trace_recorder"].record(
                scanner=self.name,
                check_name="exception check",
                check_family="test",
                target="fixture target",
                target_url=config.target,
                status=TraceStatus.ERROR,
                security_expectation="Trace events survive recoverable scanner errors.",
                common_exploit="A scanner crash hides proof already collected.",
                observed_behavior="Scanner recorded trace evidence before raising.",
                verdict_reason="The scanner raised after recording trace evidence.",
            )
            raise RuntimeError("scanner exploded")

    class PassingScanner:
        name = "passing_scanner"
        category = "Trace"
        requires_stack = ["any"]
        requires_second_account = False

        def run(self, session, listeners, config):
            return []

    events = []
    config = _make_runner_config(["trace_then_raise", "passing_scanner"])
    runner = ScanRunner(config, on_event=events.append, scan_id="trace-error-test")
    session = _FakeSession()
    api_inventory = SimpleNamespace(endpoints=[], generated_at="2026-01-01T00:00:00+00:00")

    with patch(
        "vibe_iterator.engine.runner._load_scanner",
        side_effect=[TraceThenRaiseScanner(), PassingScanner()],
    ), \
            patch("vibe_iterator.crawler.browser.launch", return_value=session), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=[]), \
            patch("vibe_iterator.listeners.network.NetworkListener.attach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.attach"), \
            patch("vibe_iterator.listeners.network.NetworkListener.summary", return_value={"total": 0}), \
            patch("vibe_iterator.listeners.network.NetworkListener.detach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.detach"), \
            patch("vibe_iterator.engine.runner.build_api_inventory", return_value=api_inventory):
        result = await runner.run("dev")

    assert result.status == "completed"
    assert [(item.scanner_name, item.status) for item in result.scanner_results] == [
        ("trace_then_raise", "error"),
        ("passing_scanner", "passed"),
    ]
    assert len(result.trace_events) == 1
    assert result.trace_events[0]["scanner"] == "trace_then_raise"
    assert result.trace_events[0]["status"] == "error"
    assert result.trace_summary == {
        "total": 1,
        "failed": 0,
        "passed": 0,
        "skipped": 0,
        "inconclusive": 0,
        "error": 1,
    }

    event_types_and_names = [
        (event.type, event.data.get("scanner_name") or event.data.get("scanner"))
        for event in events
    ]
    trace_event_indexes = [
        idx for idx, (event_type, _) in enumerate(event_types_and_names)
        if event_type == "trace_event"
    ]
    second_scanner_started_index = event_types_and_names.index(
        ("scanner_started", "passing_scanner")
    )
    assert len(trace_event_indexes) == 1
    assert trace_event_indexes[0] < second_scanner_started_index


@pytest.mark.asyncio
async def test_runner_ignores_late_trace_records_after_scanner_timeout() -> None:
    stale_listeners = None

    class TimeoutScanner:
        name = "timeout_scanner"
        category = "Trace"
        requires_stack = ["any"]
        requires_second_account = False

        def run(self, session, listeners, config):
            nonlocal stale_listeners
            stale_listeners = listeners
            time.sleep(0.2)
            return []

    class LaterScanner:
        name = "later_scanner"
        category = "Trace"
        requires_stack = ["any"]
        requires_second_account = False

        def run(self, session, listeners, config):
            assert stale_listeners is not None
            stale_listeners["trace_recorder"].record(
                scanner="timeout_scanner",
                check_name="late timeout check",
                check_family="test",
                target="fixture target",
                target_url=config.target,
                status=TraceStatus.ERROR,
                security_expectation="Timed-out scanner trace writes are ignored after timeout.",
                common_exploit="A late timeout write is emitted during a later scanner.",
                observed_behavior="A stale recorder reference was used after timeout.",
                verdict_reason="The scanner had already timed out.",
            )
            return []

    events = []
    config = _make_runner_config(["timeout_scanner", "later_scanner"])
    config.scanner_timeout_seconds = 0.02
    runner = ScanRunner(config, on_event=events.append, scan_id="trace-timeout-test")
    session = _FakeSession()
    api_inventory = SimpleNamespace(endpoints=[], generated_at="2026-01-01T00:00:00+00:00")

    with patch(
        "vibe_iterator.engine.runner._load_scanner",
        side_effect=[TimeoutScanner(), LaterScanner()],
    ), \
            patch("vibe_iterator.crawler.browser.launch", return_value=session), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=[]), \
            patch("vibe_iterator.listeners.network.NetworkListener.attach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.attach"), \
            patch("vibe_iterator.listeners.network.NetworkListener.summary", return_value={"total": 0}), \
            patch("vibe_iterator.listeners.network.NetworkListener.detach"), \
            patch("vibe_iterator.listeners.console.ConsoleListener.detach"), \
            patch("vibe_iterator.engine.runner.build_api_inventory", return_value=api_inventory):
        result = await runner.run("dev")

    assert result.status == "completed"
    assert [(item.scanner_name, item.status) for item in result.scanner_results] == [
        ("timeout_scanner", "timeout"),
        ("later_scanner", "passed"),
    ]
    assert result.trace_events == []
    assert result.trace_summary == {
        "total": 0,
        "failed": 0,
        "passed": 0,
        "skipped": 0,
        "inconclusive": 0,
        "error": 0,
    }
    assert [event.type for event in events].count("trace_event") == 0
