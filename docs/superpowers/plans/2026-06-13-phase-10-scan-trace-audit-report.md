# Phase 10 Scan Trace Audit Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an audit-grade scan trace system that records all tested checks, passed checks, skipped checks, failed findings, API Intelligence decisions, request/response evidence, scan pacing, and dashboard/export visibility.

**Architecture:** Add a shared trace model and recorder under `vibe_iterator/evidence/trace.py`, attach it to each scan through `ScanRunner`, and serialize trace events with scan results. Start by tracing timing/page crawl, `rate_limit_check`, and API Intelligence decisions, then surface that trace through REST results, the live dashboard, and exported HTML.

**Tech Stack:** Python dataclasses, FastAPI route serialization, Selenium crawler timing, existing scanner interfaces, vanilla dashboard JavaScript/CSS, Jinja2 report templates, pytest.

---

## File Structure

Create:

- `vibe_iterator/evidence/trace.py` - trace dataclasses, recorder, redaction, JSON serialization.
- `tests/test_evidence/test_trace.py` - trace model, serialization, and redaction tests.
- `tests/test_engine/test_scan_trace.py` - runner/result trace serialization tests.

Modify:

- `vibe_iterator/config.py` - add `ScanTimingConfig`, profile resolution, YAML parsing, validation.
- `vibe_iterator/crawler/navigator.py` - use scan timing waits and emit crawl progress callbacks.
- `vibe_iterator/engine/runner.py` - create `TraceRecorder`, attach it to listeners, emit trace events, serialize trace data into `ScanResult`.
- `vibe_iterator/history.py` - include trace data in saved results.
- `vibe_iterator/api_inventory.py` - optionally accept a recorder and emit API Intelligence trace events.
- `vibe_iterator/scanners/rate_limit_check.py` - record failed, passed, skipped, and inconclusive burst checks.
- `vibe_iterator/server/routes.py` - accept timing profile override and include timing metadata in config response.
- `vibe_iterator/server/static/index.html` - add scan pacing selector.
- `vibe_iterator/server/static/results.html` - add trace sections.
- `vibe_iterator/server/static/js/app.js` - send timing profile, render trace sections and live trace logs.
- `vibe_iterator/server/static/css/dashboard.css` - style trace panels and JSON evidence blocks.
- `vibe_iterator/report/generator.py` - pass trace data into the export template.
- `vibe_iterator/report/templates/report.html.j2` - render Passed Checks, Skipped/Inconclusive/Errors, API Intelligence Trace, and Scan Trace Appendix.
- `README.md`, `docs/CONFIG.md`, `docs/SCANNERS.md` - document timing profiles and scan trace behavior after implementation.

Test:

- `tests/test_config.py`
- `tests/test_crawler/test_navigator.py`
- `tests/test_engine/test_runner.py`
- `tests/test_api_inventory.py`
- `tests/test_scanners/test_rate_limit_check.py`
- `tests/test_server/test_routes.py`
- `tests/test_server/test_frontend_static_contracts.py`
- `tests/test_report/test_generator.py`
- `tests/test_docs/test_encoding.py`

Implementation checkpoints should commit after each task.

---

### Task 1: Add Scan Timing Configuration

**Files:**
- Modify: `vibe_iterator/config.py`
- Modify: `vibe-iterator.config.yaml.example`
- Test: `tests/test_config.py`

- [ ] **Step 1: Write failing config tests**

Add these tests to `tests/test_config.py`:

```python
def test_scan_timing_defaults_to_balanced(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=test@example.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=secret\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )

    cfg = load_config(env_path=env, yaml_path=tmp_path / "missing.yaml")

    assert cfg.scan_timing.profile == "balanced"
    assert cfg.scan_timing.page_load_wait_seconds == 3.0
    assert cfg.scan_timing.between_pages_seconds == 1.0
    assert cfg.scan_timing.between_scanners_seconds == 1.0
    assert cfg.scan_timing.between_active_probes_ms == 500
    assert cfg.scan_timing.request_timeout_seconds == 8.0
    assert cfg.scan_timing.capture_network_idle_seconds == 2.0


def test_scan_timing_thorough_profile(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=test@example.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=secret\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scan_timing:\n  profile: thorough\n", encoding="utf-8")

    cfg = load_config(env_path=env, yaml_path=yaml_file)

    assert cfg.scan_timing.profile == "thorough"
    assert cfg.scan_timing.page_load_wait_seconds == 5.0
    assert cfg.scan_timing.capture_network_idle_seconds == 3.0
    assert cfg.scan_timing.between_active_probes_ms == 750


def test_scan_timing_custom_values(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=test@example.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=secret\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        "scan_timing:\n"
        "  profile: custom\n"
        "  page_load_wait_seconds: 4\n"
        "  between_pages_seconds: 2\n"
        "  between_scanners_seconds: 3\n"
        "  between_active_probes_ms: 250\n"
        "  request_timeout_seconds: 9\n"
        "  capture_network_idle_seconds: 4\n",
        encoding="utf-8",
    )

    cfg = load_config(env_path=env, yaml_path=yaml_file)

    assert cfg.scan_timing.profile == "custom"
    assert cfg.scan_timing.page_load_wait_seconds == 4.0
    assert cfg.scan_timing.between_pages_seconds == 2.0
    assert cfg.scan_timing.between_scanners_seconds == 3.0
    assert cfg.scan_timing.between_active_probes_ms == 250
    assert cfg.scan_timing.request_timeout_seconds == 9.0
    assert cfg.scan_timing.capture_network_idle_seconds == 4.0


def test_scan_timing_rejects_invalid_profile(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=test@example.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=secret\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scan_timing:\n  profile: frantic\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="scan_timing.profile"):
        load_config(env_path=env, yaml_path=yaml_file)
```

- [ ] **Step 2: Run tests to verify failure**

Run:

```powershell
python -m pytest tests/test_config.py::test_scan_timing_defaults_to_balanced tests/test_config.py::test_scan_timing_thorough_profile tests/test_config.py::test_scan_timing_custom_values tests/test_config.py::test_scan_timing_rejects_invalid_profile -q
```

Expected: fails because `Config` has no `scan_timing` field.

- [ ] **Step 3: Add timing config dataclass and parser**

In `vibe_iterator/config.py`, add near `StackConfig`:

```python
_SCAN_TIMING_PROFILES: dict[str, dict[str, float | int]] = {
    "fast": {
        "page_load_wait_seconds": 1.0,
        "between_pages_seconds": 0.25,
        "between_scanners_seconds": 0.25,
        "between_active_probes_ms": 100,
        "request_timeout_seconds": 5.0,
        "capture_network_idle_seconds": 0.5,
    },
    "balanced": {
        "page_load_wait_seconds": 3.0,
        "between_pages_seconds": 1.0,
        "between_scanners_seconds": 1.0,
        "between_active_probes_ms": 500,
        "request_timeout_seconds": 8.0,
        "capture_network_idle_seconds": 2.0,
    },
    "thorough": {
        "page_load_wait_seconds": 5.0,
        "between_pages_seconds": 2.0,
        "between_scanners_seconds": 2.0,
        "between_active_probes_ms": 750,
        "request_timeout_seconds": 10.0,
        "capture_network_idle_seconds": 3.0,
    },
}


@dataclass
class ScanTimingConfig:
    """Pacing settings used by page crawl and active scanner probes."""

    profile: str = "balanced"
    page_load_wait_seconds: float = 3.0
    between_pages_seconds: float = 1.0
    between_scanners_seconds: float = 1.0
    between_active_probes_ms: int = 500
    request_timeout_seconds: float = 8.0
    capture_network_idle_seconds: float = 2.0
```

Add `scan_timing: ScanTimingConfig = field(default_factory=ScanTimingConfig)` to `Config`.

Add this helper before `load_config()` returns:

```python
def _load_scan_timing(yaml_data: dict) -> ScanTimingConfig:
    raw = yaml_data.get("scan_timing", {}) or {}
    if not isinstance(raw, dict):
        raise ConfigError("scan_timing must be a mapping.")

    profile = str(raw.get("profile", "balanced")).strip().lower()
    if profile not in {"fast", "balanced", "thorough", "custom"}:
        raise ConfigError("scan_timing.profile must be one of: fast, balanced, thorough, custom.")

    base = dict(_SCAN_TIMING_PROFILES.get(profile if profile != "custom" else "balanced", {}))
    for key in (
        "page_load_wait_seconds",
        "between_pages_seconds",
        "between_scanners_seconds",
        "between_active_probes_ms",
        "request_timeout_seconds",
        "capture_network_idle_seconds",
    ):
        if key in raw:
            base[key] = raw[key]

    try:
        timing = ScanTimingConfig(
            profile=profile,
            page_load_wait_seconds=float(base["page_load_wait_seconds"]),
            between_pages_seconds=float(base["between_pages_seconds"]),
            between_scanners_seconds=float(base["between_scanners_seconds"]),
            between_active_probes_ms=int(base["between_active_probes_ms"]),
            request_timeout_seconds=float(base["request_timeout_seconds"]),
            capture_network_idle_seconds=float(base["capture_network_idle_seconds"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"scan_timing configuration is invalid: {exc}") from exc

    if timing.page_load_wait_seconds < 0:
        raise ConfigError("scan_timing.page_load_wait_seconds must be 0 or greater.")
    if timing.between_pages_seconds < 0:
        raise ConfigError("scan_timing.between_pages_seconds must be 0 or greater.")
    if timing.between_scanners_seconds < 0:
        raise ConfigError("scan_timing.between_scanners_seconds must be 0 or greater.")
    if timing.between_active_probes_ms < 0:
        raise ConfigError("scan_timing.between_active_probes_ms must be 0 or greater.")
    if timing.request_timeout_seconds <= 0:
        raise ConfigError("scan_timing.request_timeout_seconds must be greater than 0.")
    if timing.capture_network_idle_seconds < 0:
        raise ConfigError("scan_timing.capture_network_idle_seconds must be 0 or greater.")

    return timing
```

Inside `load_config()`, call:

```python
    scan_timing = _load_scan_timing(yaml_data)
```

Pass `scan_timing=scan_timing` into `Config(...)`.

- [ ] **Step 4: Update example config**

In `vibe-iterator.config.yaml.example`, add:

```yaml
scan_timing:
  profile: balanced # fast | balanced | thorough | custom
  page_load_wait_seconds: 3
  between_pages_seconds: 1
  between_scanners_seconds: 1
  between_active_probes_ms: 500
  request_timeout_seconds: 8
  capture_network_idle_seconds: 2
```

- [ ] **Step 5: Run tests to verify pass**

Run:

```powershell
python -m pytest tests/test_config.py -q
```

Expected: all config tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/config.py vibe-iterator.config.yaml.example tests/test_config.py
git commit -m "feat: add scan timing profiles"
```

---

### Task 2: Add Trace Model, Recorder, And Redaction

**Files:**
- Create: `vibe_iterator/evidence/trace.py`
- Create: `tests/test_evidence/test_trace.py`
- Modify: `vibe_iterator/evidence/__init__.py`

- [ ] **Step 1: Write failing trace tests**

Create `tests/test_evidence/test_trace.py`:

```python
from __future__ import annotations

from vibe_iterator.evidence.trace import (
    ScanTraceEvent,
    TraceAction,
    TraceRecorder,
    TraceStatus,
    redact_value,
)


def test_trace_event_serializes_request_response_json() -> None:
    event = ScanTraceEvent(
        scanner="rate_limit_check",
        check_name="Login burst rate limit",
        check_family="Rate Limiting",
        target="POST /api/auth/login",
        status=TraceStatus.FAILED,
        security_expectation="Repeated failed login attempts should receive 429.",
        common_exploit="Credential stuffing burst",
        observed_behavior="10 requests returned 401.",
        verdict_reason="No throttling was observed.",
        recommendation="Add rate limiting.",
        actions=[
            TraceAction(
                label="attempt 1",
                request={
                    "method": "POST",
                    "url": "http://localhost:4000/api/auth/login",
                    "json": {"email": "probe@vibe-iterator-test.invalid", "password": "secret"},
                },
                response={"status": 401, "json": {"error": "Invalid credentials"}},
                duration_ms=12.5,
            )
        ],
        finding_id="finding-1",
    )

    data = event.to_dict()

    assert data["status"] == "failed"
    assert data["recommendation"] == "Add rate limiting."
    assert data["actions"][0]["request"]["json"]["password"] == "[REDACTED]"
    assert data["actions"][0]["response"]["json"] == {"error": "Invalid credentials"}


def test_passed_trace_does_not_keep_recommendation() -> None:
    event = ScanTraceEvent(
        scanner="xss_check",
        check_name="Reflected XSS marker",
        check_family="Injection",
        target="GET /search?q=",
        status=TraceStatus.PASSED,
        security_expectation="Injected markup should be encoded.",
        common_exploit="Reflected XSS probe",
        observed_behavior="Marker was encoded.",
        verdict_reason="Response did not reflect executable markup.",
        recommendation="Change output encoding.",
    )

    assert event.to_dict()["recommendation"] is None


def test_recorder_groups_trace_events_by_status() -> None:
    recorder = TraceRecorder()
    recorder.record(
        scanner="api_intelligence",
        check_name="Route candidate",
        check_family="API Inventory",
        target="POST /api/auth/verify",
        status=TraceStatus.PASSED,
        security_expectation="Only real endpoints enter inventory.",
        common_exploit="Route discovery",
        observed_behavior="Generic route echo rejected.",
        verdict_reason="No route-specific evidence.",
    )
    recorder.record(
        scanner="rate_limit_check",
        check_name="Login burst",
        check_family="Rate Limiting",
        target="POST /api/auth/login",
        status=TraceStatus.FAILED,
        security_expectation="429 by attempt 6.",
        common_exploit="Credential stuffing burst",
        observed_behavior="No 429.",
        verdict_reason="No throttling.",
        recommendation="Add rate limiting.",
    )

    summary = recorder.summary()

    assert summary == {
        "total": 2,
        "failed": 1,
        "passed": 1,
        "skipped": 0,
        "inconclusive": 0,
        "error": 0,
    }


def test_redaction_masks_sensitive_values() -> None:
    value = {
        "Authorization": "Bearer abc.def.ghi",
        "cookie": "session=secret",
        "email": "realuser@example.com",
        "nested": {"api_key": "sk_live_123", "safe": "ok"},
    }

    redacted = redact_value(value)

    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["cookie"] == "[REDACTED]"
    assert redacted["email"] == "r***@example.com"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert redacted["nested"]["safe"] == "ok"
```

- [ ] **Step 2: Run tests to verify failure**

Run:

```powershell
python -m pytest tests/test_evidence/test_trace.py -q
```

Expected: import failure because `vibe_iterator.evidence.trace` does not exist.

- [ ] **Step 3: Implement trace model**

Create `vibe_iterator/evidence/trace.py`:

```python
"""Structured scan trace events and redaction helpers."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

_SECRET_KEYWORDS = {
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "refresh_token",
    "access_token",
    "api_key",
    "apikey",
    "supabase_anon_key",
    "supabase_service_key",
    "csrf",
    "session",
}
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class TraceStatus(str, Enum):
    FAILED = "failed"
    PASSED = "passed"
    SKIPPED = "skipped"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


@dataclass
class TraceAction:
    """One concrete request/response/action inside a trace event."""

    label: str
    request: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    duration_ms: float | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "request": redact_value(self.request) if self.request is not None else None,
            "response": redact_value(self.response) if self.response is not None else None,
            "duration_ms": self.duration_ms,
            "note": self.note,
        }


@dataclass
class ScanTraceEvent:
    """A single security experiment and its verdict."""

    scanner: str
    check_name: str
    check_family: str
    target: str
    status: TraceStatus
    security_expectation: str
    common_exploit: str
    observed_behavior: str
    verdict_reason: str
    target_url: str | None = None
    actions: list[TraceAction] = field(default_factory=list)
    recommendation: str | None = None
    finding_id: str | None = None
    id: str = field(default_factory=lambda: f"trace_{uuid.uuid4().hex}")
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        recommendation = self.recommendation if self.status == TraceStatus.FAILED else None
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "scanner": self.scanner,
            "check_name": self.check_name,
            "check_family": self.check_family,
            "target": self.target,
            "target_url": self.target_url,
            "status": self.status.value,
            "security_expectation": self.security_expectation,
            "common_exploit": self.common_exploit,
            "actions": [action.to_dict() for action in self.actions],
            "observed_behavior": self.observed_behavior,
            "verdict_reason": self.verdict_reason,
            "recommendation": recommendation,
            "finding_id": self.finding_id,
            "metadata": redact_value(self.metadata),
        }


class TraceRecorder:
    """Append-only recorder shared across one scan."""

    def __init__(self) -> None:
        self._events: list[ScanTraceEvent] = []

    def record(self, **kwargs: Any) -> ScanTraceEvent:
        event = ScanTraceEvent(**kwargs)
        self._events.append(event)
        return event

    def add(self, event: ScanTraceEvent) -> ScanTraceEvent:
        self._events.append(event)
        return event

    def events(self) -> list[ScanTraceEvent]:
        return list(self._events)

    def to_list(self) -> list[dict[str, Any]]:
        return [event.to_dict() for event in self._events]

    def summary(self) -> dict[str, int]:
        counts = {status.value: 0 for status in TraceStatus}
        for event in self._events:
            counts[event.status.value] += 1
        return {"total": len(self._events), **counts}


def redact_value(value: Any, *, key: str | None = None) -> Any:
    lowered_key = (key or "").lower()
    if lowered_key and any(secret in lowered_key for secret in _SECRET_KEYWORDS):
        return "[REDACTED]"

    if isinstance(value, dict):
        return {str(k): redact_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        if _JWT_RE.search(value):
            return _JWT_RE.sub("[REDACTED_JWT]", value)
        if _EMAIL_RE.match(value):
            return _mask_email(value)
        return value
    return value


def _mask_email(email: str) -> str:
    local, domain = email.split("@", 1)
    if not local:
        return f"***@{domain}"
    return f"{local[:1]}***@{domain}"
```

- [ ] **Step 4: Export trace API from package**

Update `vibe_iterator/evidence/__init__.py`:

```python
"""Evidence helpers for Vibe Iterator."""

from vibe_iterator.evidence.trace import ScanTraceEvent, TraceAction, TraceRecorder, TraceStatus

__all__ = ["ScanTraceEvent", "TraceAction", "TraceRecorder", "TraceStatus"]
```

- [ ] **Step 5: Run tests**

Run:

```powershell
python -m pytest tests/test_evidence/test_trace.py -q
```

Expected: all trace tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/evidence/__init__.py vibe_iterator/evidence/trace.py tests/test_evidence/test_trace.py
git commit -m "feat: add scan trace recorder"
```

---

### Task 3: Serialize Trace Events With Scan Results

**Files:**
- Modify: `vibe_iterator/engine/runner.py`
- Modify: `vibe_iterator/history.py`
- Test: `tests/test_engine/test_scan_trace.py`
- Test: `tests/test_engine/test_runner.py`

- [ ] **Step 1: Write failing serialization tests**

Create `tests/test_engine/test_scan_trace.py`:

```python
from __future__ import annotations

from vibe_iterator.engine.runner import ScanResult
from vibe_iterator.evidence.trace import TraceRecorder, TraceStatus
from vibe_iterator.history import serialize_result


def test_scan_result_serializes_trace_events() -> None:
    recorder = TraceRecorder()
    recorder.record(
        scanner="rate_limit_check",
        check_name="Login burst",
        check_family="Rate Limiting",
        target="POST /api/auth/login",
        status=TraceStatus.PASSED,
        security_expectation="429 by attempt 6.",
        common_exploit="Credential stuffing burst",
        observed_behavior="429 returned.",
        verdict_reason="Rate limit active.",
    )
    result = ScanResult(
        scan_id="scan-1",
        stage="pre-deploy",
        target="http://localhost:3000",
        status="completed",
        started_at="2026-06-13T00:00:00Z",
        completed_at="2026-06-13T00:01:00Z",
        findings=[],
        scanner_results=[],
        finding_marks=[],
        score=100,
        score_grade="A",
        duration_seconds=60,
        pages_crawled=[],
        requests_captured={"total": 0},
        stack_detected="custom",
        stack_detection_source="auto-detect",
        second_account_used=False,
        scanner_overrides_applied=None,
        trace_events=recorder.to_list(),
        trace_summary=recorder.summary(),
    )

    data = serialize_result(result)

    assert data["trace_summary"]["passed"] == 1
    assert data["trace_events"][0]["scanner"] == "rate_limit_check"
    assert data["trace_events"][0]["recommendation"] is None
```

- [ ] **Step 2: Run test to verify failure**

Run:

```powershell
python -m pytest tests/test_engine/test_scan_trace.py -q
```

Expected: fails because `ScanResult` does not accept `trace_events` or `trace_summary`.

- [ ] **Step 3: Add trace fields to `ScanResult`**

In `vibe_iterator/engine/runner.py`, add fields to `ScanResult`:

```python
    trace_events: list[dict[str, Any]] = field(default_factory=list)
    trace_summary: dict[str, int] = field(default_factory=dict)
    timing_profile: dict[str, Any] = field(default_factory=dict)
```

Also import `field`:

```python
from dataclasses import dataclass, field
```

When `ScanRunner` initializes `_result`, set:

```python
            trace_events=[],
            trace_summary={"total": 0, "failed": 0, "passed": 0, "skipped": 0, "inconclusive": 0, "error": 0},
            timing_profile={
                "profile": self.config.scan_timing.profile,
                "page_load_wait_seconds": self.config.scan_timing.page_load_wait_seconds,
                "between_pages_seconds": self.config.scan_timing.between_pages_seconds,
                "between_scanners_seconds": self.config.scan_timing.between_scanners_seconds,
                "between_active_probes_ms": self.config.scan_timing.between_active_probes_ms,
                "request_timeout_seconds": self.config.scan_timing.request_timeout_seconds,
                "capture_network_idle_seconds": self.config.scan_timing.capture_network_idle_seconds,
            },
```

- [ ] **Step 4: Update result serialization**

In `vibe_iterator/history.py`, add these keys in `serialize_result(result)`:

```python
        "trace_events": getattr(result, "trace_events", []),
        "trace_summary": getattr(result, "trace_summary", {}),
        "timing_profile": getattr(result, "timing_profile", {}),
```

If `serialize_result()` manually builds nested data, place these near `discovered_surface` and `scanner_results`.

- [ ] **Step 5: Run tests**

Run:

```powershell
python -m pytest tests/test_engine/test_scan_trace.py tests/test_engine/test_runner.py -q
```

Expected: tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/engine/runner.py vibe_iterator/history.py tests/test_engine/test_scan_trace.py tests/test_engine/test_runner.py
git commit -m "feat: serialize scan trace results"
```

---

### Task 4: Wire Trace Recorder Into ScanRunner And Live Events

**Files:**
- Modify: `vibe_iterator/engine/runner.py`
- Test: `tests/test_engine/test_runner.py`
- Test: `tests/test_engine/test_scan_trace.py`

- [ ] **Step 1: Write failing runner trace event test**

Add this to `tests/test_engine/test_scan_trace.py`:

```python
def test_runner_exposes_trace_recorder_to_scanners(monkeypatch):
    from vibe_iterator.engine import runner as runner_mod
    from vibe_iterator.evidence.trace import TraceStatus

    events = []
    config = _make_runner_config(scanners=["rate_limit_check"])

    class FakeScanner:
        name = "rate_limit_check"

        def run(self, session, listeners, config):
            listeners["trace_recorder"].record(
                scanner="rate_limit_check",
                check_name="Fake check",
                check_family="Rate Limiting",
                target="POST /api/auth/login",
                status=TraceStatus.PASSED,
                security_expectation="429 by attempt 6.",
                common_exploit="Credential stuffing burst",
                observed_behavior="429 returned.",
                verdict_reason="Rate limit active.",
            )
            return []

    monkeypatch.setattr(runner_mod.browser_mod, "launch", lambda headless=False: _FakeSession())
    monkeypatch.setattr("vibe_iterator.crawler.auth.login", lambda *args, **kwargs: None)
    monkeypatch.setattr("vibe_iterator.crawler.navigator.crawl_pages", lambda *args, **kwargs: [])
    monkeypatch.setattr(runner_mod, "_load_scanner", lambda name: FakeScanner())

    result = asyncio.run(runner_mod.ScanRunner(config, events.append).run("pre-deploy"))

    assert result.trace_summary["passed"] == 1
    assert result.trace_events[0]["check_name"] == "Fake check"
    assert any(event.type == "trace_event" for event in events)
```

Add local helpers in the same test file if they do not already exist:

```python
class _FakeSession:
    driver = object()

    def quit(self):
        pass


def _make_runner_config(scanners):
    from pathlib import Path
    from types import SimpleNamespace

    from vibe_iterator.config import Config, ScanTimingConfig, StackConfig
    from vibe_iterator.api_inventory import ApiIntelligenceConfig

    return Config(
        target="http://localhost:3000",
        test_email="test@example.com",
        test_password="secret",
        test_email_2=None,
        test_password_2=None,
        supabase_url=None,
        supabase_anon_key=None,
        pages=["/"],
        stages={"pre-deploy": scanners},
        stack=StackConfig(),
        port=3001,
        api_intelligence=ApiIntelligenceConfig(mode="off"),
        scan_timing=ScanTimingConfig(profile="fast"),
        results_dir=Path("."),
    )
```

- [ ] **Step 2: Run test to verify failure**

Run:

```powershell
python -m pytest tests/test_engine/test_scan_trace.py::test_runner_exposes_trace_recorder_to_scanners -q
```

Expected: fails because `listeners["trace_recorder"]` is missing.

- [ ] **Step 3: Add recorder to runner**

In `vibe_iterator/engine/runner.py`, import:

```python
from vibe_iterator.evidence.trace import TraceRecorder
```

Inside `ScanRunner.run()`, after listeners are created:

```python
        trace_recorder = TraceRecorder()
```

When building scanner listeners, include:

```python
                "trace_recorder": trace_recorder,
```

After each scanner finishes and before result status completion, sync:

```python
                if self._result is not None:
                    self._result.trace_events = trace_recorder.to_list()
                    self._result.trace_summary = trace_recorder.summary()
```

Emit trace events after scanner execution:

```python
                for trace_event in trace_recorder.to_list()[len(self._result.trace_events):]:
                    self._emit("trace_event", trace_event)
```

Use an integer `last_trace_emit_count = 0` before the scanner loop and update it safely:

```python
                serialized_trace = trace_recorder.to_list()
                for trace_event in serialized_trace[last_trace_emit_count:]:
                    self._emit("trace_event", trace_event)
                last_trace_emit_count = len(serialized_trace)
                self._result.trace_events = serialized_trace
                self._result.trace_summary = trace_recorder.summary()
```

- [ ] **Step 4: Run tests**

Run:

```powershell
python -m pytest tests/test_engine/test_scan_trace.py tests/test_engine/test_runner.py -q
```

Expected: tests pass.

- [ ] **Step 5: Commit**

```powershell
git add -- vibe_iterator/engine/runner.py tests/test_engine/test_scan_trace.py
git commit -m "feat: attach trace recorder to scan runner"
```

---

### Task 5: Apply Page Crawl Timing And Progress Events

**Files:**
- Modify: `vibe_iterator/crawler/navigator.py`
- Modify: `vibe_iterator/engine/runner.py`
- Test: `tests/test_crawler/test_navigator.py`
- Test: `tests/test_engine/test_runner.py`

- [ ] **Step 1: Write failing navigator timing test**

Create or update `tests/test_crawler/test_navigator.py`:

```python
from __future__ import annotations

from types import SimpleNamespace

from vibe_iterator.config import ScanTimingConfig
from vibe_iterator.crawler import navigator


class FakeDriver:
    title = "Dashboard"

    def __init__(self):
        self.urls = []
        self.timeout = None

    def set_page_load_timeout(self, timeout):
        self.timeout = timeout

    def get(self, url):
        self.urls.append(url)

    def get_log(self, name):
        return []


def test_crawl_pages_uses_scan_timing_waits(monkeypatch):
    sleeps = []
    events = []
    driver = FakeDriver()
    session = SimpleNamespace(driver=driver)
    config = SimpleNamespace(
        target="http://localhost:3000",
        pages=["/", "/dashboard"],
        scan_timing=ScanTimingConfig(
            profile="custom",
            page_load_wait_seconds=4,
            between_pages_seconds=2,
            capture_network_idle_seconds=1,
        ),
    )

    monkeypatch.setattr(navigator.time, "sleep", sleeps.append)

    pages = navigator.crawl_pages(session, config, on_progress=events.append)

    assert [page.url for page in pages] == ["http://localhost:3000/", "http://localhost:3000/dashboard"]
    assert 4 in sleeps
    assert 1 in sleeps
    assert 2 in sleeps
    assert any(event["type"] == "page_crawl_waiting" for event in events)
```

- [ ] **Step 2: Run test to verify failure**

Run:

```powershell
python -m pytest tests/test_crawler/test_navigator.py::test_crawl_pages_uses_scan_timing_waits -q
```

Expected: fails because `crawl_pages()` has no `on_progress` parameter and does not use `config.scan_timing`.

- [ ] **Step 3: Update navigator timing**

In `vibe_iterator/crawler/navigator.py`, update signature:

```python
def crawl_pages(
    session: BrowserSession,
    config: Config,
    *,
    on_page: object | None = None,
    on_progress: object | None = None,
    network_listener: Any | None = None,
) -> list[PageMetadata]:
```

Add helper:

```python
def _progress(callback: object | None, event_type: str, data: dict[str, Any]) -> None:
    if callback is None:
        return
    try:
        callback({"type": event_type, "data": data})
    except Exception:
        pass
```

Inside loop, before `_visit()`:

```python
        _progress(on_progress, "page_crawl_started", {"url": url, "path": path})
```

After `_visit()`:

```python
        timing = getattr(config, "scan_timing", None)
        page_wait = float(getattr(timing, "page_load_wait_seconds", _SETTLE_DELAY))
        network_idle = float(getattr(timing, "capture_network_idle_seconds", 0))
        between_pages = float(getattr(timing, "between_pages_seconds", _SETTLE_DELAY))

        if page_wait > 0:
            _progress(on_progress, "page_crawl_waiting", {"url": url, "seconds": page_wait, "reason": "page_load"})
            time.sleep(page_wait)
        if network_idle > 0:
            _progress(on_progress, "page_crawl_waiting", {"url": url, "seconds": network_idle, "reason": "network_idle"})
            time.sleep(network_idle)

        raw_logs = _drain_performance_log(driver)
        if network_listener is not None:
            try:
                network_listener.process_raw_logs(raw_logs)
            except Exception:
                pass

        _progress(on_progress, "page_crawl_completed", {"url": meta.url, "status_code": meta.status_code})
```

Replace final `time.sleep(_SETTLE_DELAY)` with:

```python
        if between_pages > 0 and path != config.pages[-1]:
            time.sleep(between_pages)
```

Keep `_visit()` draining logs for status extraction; the post-wait drain captures late async requests.

- [ ] **Step 4: Wire runner progress into scan events**

In `ScanRunner.run()`, call crawler:

```python
            def _on_page_progress(event: dict[str, Any]) -> None:
                self._emit(event["type"], event["data"])

            pages = nav_mod.crawl_pages(
                session,
                self.config,
                on_page=_on_page,
                on_progress=_on_page_progress,
                network_listener=network,
            )
```

- [ ] **Step 5: Run tests**

Run:

```powershell
python -m pytest tests/test_crawler/test_navigator.py tests/test_engine/test_runner.py -q
```

Expected: tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/crawler/navigator.py vibe_iterator/engine/runner.py tests/test_crawler/test_navigator.py tests/test_engine/test_runner.py
git commit -m "feat: add paced page crawl progress"
```

---

### Task 6: Add Rate Limit Trace Pilot

**Files:**
- Modify: `vibe_iterator/scanners/rate_limit_check.py`
- Test: `tests/test_scanners/test_rate_limit_check.py`

- [ ] **Step 1: Write failing rate-limit trace tests**

Add to `tests/test_scanners/test_rate_limit_check.py`:

```python
from vibe_iterator.evidence.trace import TraceRecorder


def test_rate_limit_records_failed_burst_trace(monkeypatch) -> None:
    recorder = TraceRecorder()
    findings = _run(
        burst_responses=[(401, {"content-type": "application/json"}, '{"error":"invalid credentials"}')] * 10,
        trace_recorder=recorder,
    )

    assert len(findings) == 1
    events = recorder.to_list()
    assert events[0]["scanner"] == "rate_limit_check"
    assert events[0]["status"] == "failed"
    assert events[0]["common_exploit"] == "Credential stuffing and brute-force login burst"
    assert len(events[0]["actions"]) == 10
    assert events[0]["actions"][0]["response"]["status"] == 401
    assert events[0]["recommendation"]


def test_rate_limit_records_passed_burst_trace() -> None:
    recorder = TraceRecorder()
    findings = _run(
        burst_responses=[
            (401, {}, '{"error":"invalid credentials"}'),
            (401, {}, '{"error":"invalid credentials"}'),
            (401, {}, '{"error":"invalid credentials"}'),
            (401, {}, '{"error":"invalid credentials"}'),
            (401, {}, '{"error":"invalid credentials"}'),
            (429, {"retry-after": "60"}, '{"error":"rate limited"}'),
        ],
        trace_recorder=recorder,
    )

    assert findings == []
    events = recorder.to_list()
    assert events[0]["status"] == "passed"
    assert events[0]["recommendation"] is None
    assert events[0]["observed_behavior"] == "Received HTTP 429 with Retry-After on attempt 6."


def test_rate_limit_records_skipped_missing_endpoint_trace() -> None:
    recorder = TraceRecorder()
    findings = _run(active_path=None, trace_recorder=recorder)

    assert findings == []
    assert any(event["status"] == "skipped" for event in recorder.to_list())
```

Update `_run()` test helper signature:

```python
    trace_recorder=None,
```

and pass listener:

```python
            listeners={"network": network, "trace_recorder": trace_recorder} if trace_recorder else {"network": network},
```

- [ ] **Step 2: Run tests to verify failure**

Run:

```powershell
python -m pytest tests/test_scanners/test_rate_limit_check.py::test_rate_limit_records_failed_burst_trace tests/test_scanners/test_rate_limit_check.py::test_rate_limit_records_passed_burst_trace tests/test_scanners/test_rate_limit_check.py::test_rate_limit_records_skipped_missing_endpoint_trace -q
```

Expected: fails because scanner does not record trace events.

- [ ] **Step 3: Add trace helpers to scanner**

In `vibe_iterator/scanners/rate_limit_check.py`, import:

```python
from vibe_iterator.evidence.trace import TraceAction, TraceRecorder, TraceStatus
```

At start of `run()`:

```python
        trace_recorder = listeners.get("trace_recorder")
```

Pass `trace_recorder` into `_probe_endpoint(...)` and record skipped paths when `_find_active_path()` returns `None`:

```python
            if path is None:
                _record_skipped_auth_group(trace_recorder, label, path_variants)
                continue
```

Update `_probe_endpoint()` signature:

```python
    trace_recorder: TraceRecorder | None = None,
```

Inside burst loop, collect actions:

```python
    actions: list[TraceAction] = []
```

After every `_post_full()` result:

```python
        actions.append(TraceAction(
            label=f"burst attempt {i + 1}",
            request={
                "method": "POST",
                "url": url,
                "headers": {"content-type": "application/json", "origin": origin},
                "json": json.loads(_PROBE_BODY.decode()),
            },
            response={
                "status": code,
                "headers": dict(headers),
                "json": _json_or_excerpt(body),
            },
        ))
```

Add helpers:

```python
def _json_or_excerpt(body: str) -> Any:
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return {"body_excerpt": body[:500]}


def _record_skipped_auth_group(
    trace_recorder: TraceRecorder | None,
    label: str,
    variants: list[str],
) -> None:
    if trace_recorder is None:
        return
    trace_recorder.record(
        scanner="rate_limit_check",
        check_name=f"{label} endpoint discovery",
        check_family="Rate Limiting",
        target=", ".join(variants),
        status=TraceStatus.SKIPPED,
        security_expectation="Rate-limit burst checks require a real auth endpoint.",
        common_exploit="Credential stuffing and brute-force login burst",
        observed_behavior="No route-specific auth endpoint evidence was found.",
        verdict_reason="The route group was skipped to avoid testing fake or catch-all endpoints.",
    )
```

At every terminal outcome in `_probe_endpoint()`, record:

```python
    if found_429:
        status = TraceStatus.PASSED if retry_after else TraceStatus.FAILED
        trace_recorder.record(
            scanner="rate_limit_check",
            check_name=f"{label} burst rate limit",
            check_family="Rate Limiting",
            target=f"POST {path}",
            target_url=url,
            status=status,
            security_expectation="Repeated failed auth attempts should receive HTTP 429 with Retry-After by attempt 6.",
            common_exploit="Credential stuffing and brute-force login burst",
            actions=actions,
            observed_behavior=(
                f"Received HTTP 429 with Retry-After on attempt {len(actions)}."
                if retry_after else f"Received HTTP 429 on attempt {len(actions)} without Retry-After."
            ),
            verdict_reason=(
                "The endpoint throttled repeated attempts and told clients when to retry."
                if retry_after else "The endpoint throttled attempts but omitted Retry-After."
            ),
            recommendation=None if retry_after else _REMEDIATION_C,
        )
```

For finding A, after creating the finding, set `finding_id`:

```python
        finding = _finding_a(...)
        findings.append(finding)
        if trace_recorder is not None:
            trace_recorder.record(
                scanner="rate_limit_check",
                check_name=f"{label} burst rate limit",
                check_family="Rate Limiting",
                target=f"POST {path}",
                target_url=url,
                status=TraceStatus.FAILED,
                security_expectation="Repeated failed auth attempts should receive HTTP 429 with Retry-After by attempt 6.",
                common_exploit="Credential stuffing and brute-force login burst",
                actions=actions,
                observed_behavior=f"{len(codes)} consecutive attempts returned {codes[0]}; no 429 or Retry-After was observed.",
                verdict_reason="The endpoint allowed repeated auth attempts without throttling.",
                recommendation=_REMEDIATION_A.format(label=label),
                finding_id=finding.id,
            )
```

Use the same pattern for lockout and missing Retry-After findings.

- [ ] **Step 4: Add probe pacing**

Before each burst attempt after the first:

```python
        if i > 0:
            _sleep_between_probes(config)
```

Pass `config` or `between_active_probes_ms` into `_probe_endpoint()`. Implement:

```python
def _sleep_between_probes(config: Any) -> None:
    timing = getattr(config, "scan_timing", None)
    delay_ms = int(getattr(timing, "between_active_probes_ms", 0) or 0)
    if delay_ms > 0:
        time.sleep(delay_ms / 1000)
```

Import `time`.

- [ ] **Step 5: Run rate-limit tests**

Run:

```powershell
python -m pytest tests/test_scanners/test_rate_limit_check.py tests/test_scanners/test_rate_limit_check_proof.py -q
```

Expected: tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/scanners/rate_limit_check.py tests/test_scanners/test_rate_limit_check.py
git commit -m "feat: trace rate limit checks"
```

---

### Task 7: Add API Intelligence Trace Events

**Files:**
- Modify: `vibe_iterator/api_inventory.py`
- Modify: `vibe_iterator/engine/runner.py`
- Test: `tests/test_api_inventory.py`
- Test: `tests/test_engine/test_api_inventory_integration.py`

- [ ] **Step 1: Write failing API Intelligence trace tests**

Add to `tests/test_api_inventory.py`:

```python
from vibe_iterator.evidence.trace import TraceRecorder


def test_aggressive_expansion_traces_accepted_and_rejected_candidates(monkeypatch) -> None:
    recorder = TraceRecorder()

    def fake_probe(url, method, origin, timeout):
        if url.endswith("/api/auth/login") and method == "POST":
            return (401, {"content-type": "application/json"})
        if url.endswith("/api/settings"):
            return (404, {"content-type": "application/json"})
        return None

    monkeypatch.setattr(api_inventory, "_probe_endpoint", fake_probe)
    inv = ApiInventory(
        generated_at="now",
        mode="auto",
        resolved_mode="aggressive",
        target="http://localhost:3000",
        endpoints=[],
        summary={"endpoints": 0},
    )

    api_inventory.expand_aggressive_inventory(inv, ApiIntelligenceConfig(max_route_candidates=4), trace_recorder=recorder)

    events = recorder.to_list()
    assert any(event["scanner"] == "api_intelligence" for event in events)
    assert any(event["status"] == "passed" and "accepted" in event["verdict_reason"].lower() for event in events)
    assert any(event["status"] == "skipped" and "404" in event["observed_behavior"] for event in events)
```

- [ ] **Step 2: Run test to verify failure**

Run:

```powershell
python -m pytest tests/test_api_inventory.py::test_aggressive_expansion_traces_accepted_and_rejected_candidates -q
```

Expected: fails because `expand_aggressive_inventory()` does not accept `trace_recorder`.

- [ ] **Step 3: Add trace recorder parameters**

In `vibe_iterator/api_inventory.py`, import:

```python
from vibe_iterator.evidence.trace import TraceAction, TraceRecorder, TraceStatus
```

Update signatures:

```python
def build_api_inventory(network: Any, target: str, config: ApiIntelligenceConfig, trace_recorder: TraceRecorder | None = None) -> ApiInventory:
```

```python
def expand_aggressive_inventory(
    inventory: ApiInventory,
    config: ApiIntelligenceConfig,
    trace_recorder: TraceRecorder | None = None,
) -> ApiInventory:
```

Pass `trace_recorder` from `build_api_inventory()` into `expand_aggressive_inventory()`.

- [ ] **Step 4: Record mode decision**

At the start of `build_api_inventory()` after resolving mode:

```python
    if trace_recorder is not None:
        trace_recorder.record(
            scanner="api_intelligence",
            check_name="API Intelligence mode resolution",
            check_family="API Inventory",
            target=target,
            status=TraceStatus.PASSED if resolved != "off" else TraceStatus.SKIPPED,
            security_expectation="API discovery mode should match target risk and user configuration.",
            common_exploit="API attack surface discovery",
            observed_behavior=f"Configured mode {config.mode} resolved to {resolved}.",
            verdict_reason="Public targets use safer discovery while local/private targets may use aggressive discovery."
            if resolved != "off" else "API Intelligence was disabled by configuration.",
            metadata={"configured_mode": config.mode, "resolved_mode": resolved},
        )
```

- [ ] **Step 5: Record aggressive probe decisions**

Inside aggressive probe loop, after `_probe_endpoint()`:

```python
            if probe_result is None:
                _record_inventory_probe(
                    trace_recorder, route, method, url, TraceStatus.INCONCLUSIVE,
                    "No response was received before timeout.",
                    "The candidate was not added to inventory.",
                    None,
                )
                continue

            status, headers = probe_result
            if status in {404, 405, 501}:
                _record_inventory_probe(
                    trace_recorder, route, method, url, TraceStatus.SKIPPED,
                    f"Received HTTP {status}.",
                    "The candidate was rejected because the route or method was not available.",
                    status,
                )
                continue
```

After accepting endpoint:

```python
            _record_inventory_probe(
                trace_recorder, route, method, url, TraceStatus.PASSED,
                f"Received HTTP {status} with content type {headers.get('content-type', '')}.",
                "The candidate produced endpoint evidence and was accepted into inventory.",
                status,
            )
```

Add helper:

```python
def _record_inventory_probe(
    trace_recorder: TraceRecorder | None,
    route: str,
    method: str,
    url: str,
    status: TraceStatus,
    observed_behavior: str,
    verdict_reason: str,
    response_status: int | None,
) -> None:
    if trace_recorder is None:
        return
    action = TraceAction(
        label="route candidate probe",
        request={"method": method, "url": url},
        response={"status": response_status} if response_status is not None else None,
    )
    trace_recorder.record(
        scanner="api_intelligence",
        check_name="Aggressive route candidate probe",
        check_family="API Inventory",
        target=f"{method} {route}",
        target_url=url,
        status=status,
        security_expectation="Only real endpoints should be fed into active scanners.",
        common_exploit="Route brute-force API surface discovery",
        actions=[action],
        observed_behavior=observed_behavior,
        verdict_reason=verdict_reason,
    )
```

- [ ] **Step 6: Wire runner API inventory call**

Where `ScanRunner` calls `build_api_inventory(...)`, pass:

```python
trace_recorder=trace_recorder
```

- [ ] **Step 7: Run tests**

Run:

```powershell
python -m pytest tests/test_api_inventory.py tests/test_engine/test_api_inventory_integration.py -q
```

Expected: tests pass.

- [ ] **Step 8: Commit**

```powershell
git add -- vibe_iterator/api_inventory.py vibe_iterator/engine/runner.py tests/test_api_inventory.py tests/test_engine/test_api_inventory_integration.py
git commit -m "feat: trace api intelligence decisions"
```

---

### Task 8: Expose Timing Controls And Trace Data Through Server API

**Files:**
- Modify: `vibe_iterator/server/routes.py`
- Test: `tests/test_server/test_routes.py`

- [ ] **Step 1: Write failing route tests**

Add to `tests/test_server/test_routes.py`:

```python
def test_config_includes_scan_timing(client):
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.json()
    assert data["scan_timing"]["profile"] in {"fast", "balanced", "thorough", "custom"}
    assert "profiles" in data["scan_timing"]


def test_start_scan_accepts_timing_profile(client, monkeypatch):
    started = {}

    async def fake_run(stage):
        started["stage"] = stage
        return None

    monkeypatch.setattr("vibe_iterator.engine.runner.ScanRunner.run", fake_run)
    response = client.post("/api/scan/start", json={"stage": "safe-live", "scan_timing_profile": "thorough"})

    assert response.status_code == 200
    assert client.app.state.config.scan_timing.profile == "thorough"
```

- [ ] **Step 2: Run tests to verify failure**

Run:

```powershell
python -m pytest tests/test_server/test_routes.py::test_config_includes_scan_timing tests/test_server/test_routes.py::test_start_scan_accepts_timing_profile -q
```

Expected: fails because request model and config response do not include scan timing.

- [ ] **Step 3: Extend request model**

In `vibe_iterator/server/routes.py`, update `StartScanRequest`:

```python
class StartScanRequest(BaseModel):
    stage: str
    scanner_overrides: list[str] | None = None
    api_intelligence_mode: str | None = None
    scan_timing_profile: str | None = None
```

Add:

```python
_SCAN_TIMING_MODES = {"fast", "balanced", "thorough", "custom"}
```

In `start_scan()`, validate and apply:

```python
    if body.scan_timing_profile is not None:
        if body.scan_timing_profile not in _SCAN_TIMING_MODES:
            valid = ", ".join(sorted(_SCAN_TIMING_MODES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid scan_timing_profile: '{body.scan_timing_profile}'. Valid profiles: {valid}.",
            )
        from vibe_iterator.config import _SCAN_TIMING_PROFILES
        profile = body.scan_timing_profile
        config.scan_timing.profile = profile
        if profile in _SCAN_TIMING_PROFILES:
            resolved = _SCAN_TIMING_PROFILES[profile]
            config.scan_timing.page_load_wait_seconds = float(resolved["page_load_wait_seconds"])
            config.scan_timing.between_pages_seconds = float(resolved["between_pages_seconds"])
            config.scan_timing.between_scanners_seconds = float(resolved["between_scanners_seconds"])
            config.scan_timing.between_active_probes_ms = int(resolved["between_active_probes_ms"])
            config.scan_timing.request_timeout_seconds = float(resolved["request_timeout_seconds"])
            config.scan_timing.capture_network_idle_seconds = float(resolved["capture_network_idle_seconds"])
```

- [ ] **Step 4: Add timing to config response**

In `get_config()`, add:

```python
        "scan_timing": {
            "profile": config.scan_timing.profile,
            "page_load_wait_seconds": config.scan_timing.page_load_wait_seconds,
            "between_pages_seconds": config.scan_timing.between_pages_seconds,
            "between_scanners_seconds": config.scan_timing.between_scanners_seconds,
            "between_active_probes_ms": config.scan_timing.between_active_probes_ms,
            "request_timeout_seconds": config.scan_timing.request_timeout_seconds,
            "capture_network_idle_seconds": config.scan_timing.capture_network_idle_seconds,
            "profiles": ["fast", "balanced", "thorough", "custom"],
        },
```

- [ ] **Step 5: Run server tests**

Run:

```powershell
python -m pytest tests/test_server/test_routes.py -q
```

Expected: tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/server/routes.py tests/test_server/test_routes.py
git commit -m "feat: expose scan timing controls"
```

---

### Task 9: Add Dashboard Timing Selector And Live Trace Logs

**Files:**
- Modify: `vibe_iterator/server/static/index.html`
- Modify: `vibe_iterator/server/static/js/app.js`
- Modify: `vibe_iterator/server/static/css/dashboard.css`
- Test: `tests/test_server/test_frontend_static_contracts.py`

- [ ] **Step 1: Write failing frontend contract tests**

Add to `tests/test_server/test_frontend_static_contracts.py`:

```python
def test_dashboard_has_scan_timing_selector(static_root):
    index = (static_root / "index.html").read_text(encoding="utf-8")
    app_js = (static_root / "js" / "app.js").read_text(encoding="utf-8")

    assert 'id="scan-timing-profile"' in index
    assert "scan_timing_profile" in app_js
    assert "trace_event" in app_js


def test_results_page_has_trace_sections(static_root):
    results = (static_root / "results.html").read_text(encoding="utf-8")
    app_js = (static_root / "js" / "app.js").read_text(encoding="utf-8")

    assert "passed-checks" in results
    assert "scan-trace" in results
    assert "api-intelligence-trace" in results
    assert "renderTraceSections" in app_js
```

- [ ] **Step 2: Run tests to verify failure**

Run:

```powershell
python -m pytest tests/test_server/test_frontend_static_contracts.py::test_dashboard_has_scan_timing_selector tests/test_server/test_frontend_static_contracts.py::test_results_page_has_trace_sections -q
```

Expected: fails because UI does not expose timing selector or trace sections.

- [ ] **Step 3: Add timing selector to dashboard**

In `vibe_iterator/server/static/index.html`, near the API Intelligence selector, add:

```html
<div class="control-row">
  <label for="scan-timing-profile">Scan pacing</label>
  <select id="scan-timing-profile">
    <option value="fast">Fast</option>
    <option value="balanced" selected>Balanced</option>
    <option value="thorough">Thorough</option>
    <option value="custom">Custom config</option>
  </select>
  <p class="control-hint">Slower pacing waits longer on pages and between probes to capture richer evidence.</p>
</div>
```

- [ ] **Step 4: Send timing profile in scan start**

In `vibe_iterator/server/static/js/app.js`, update scan request body creation:

```javascript
const timingSelect = document.getElementById('scan-timing-profile');
const scanTimingProfile = timingSelect ? timingSelect.value : 'balanced';
const body = {
  stage: selectedStage,
  scanner_overrides: selectedScanners.length ? selectedScanners : null,
  api_intelligence_mode: apiIntelMode,
  scan_timing_profile: scanTimingProfile,
};
```

- [ ] **Step 5: Render live trace events**

In the WebSocket event handler, add:

```javascript
if (event.type === 'trace_event') {
  appendTerminalLine(formatTraceEvent(event.data));
}
```

Add:

```javascript
function formatTraceEvent(trace) {
  const status = String(trace.status || '').toUpperCase();
  const scanner = trace.scanner || 'scanner';
  const check = trace.check_name || 'check';
  const target = trace.target || '';
  const behavior = trace.observed_behavior || trace.verdict_reason || '';
  return `[${scanner}] ${check} ${target} -> ${status}${behavior ? ' - ' + behavior : ''}`;
}
```

- [ ] **Step 6: Add results trace containers**

In `vibe_iterator/server/static/results.html`, add sections after findings:

```html
<section id="passed-checks" class="results-section">
  <h2>Passed Checks</h2>
  <div id="passed-checks-list" class="trace-list"></div>
</section>

<section id="api-intelligence-trace" class="results-section">
  <h2>API Intelligence Trace</h2>
  <div id="api-intelligence-trace-list" class="trace-list"></div>
</section>

<section id="scan-trace" class="results-section">
  <h2>Scan Trace Appendix</h2>
  <div id="scan-trace-list" class="trace-list"></div>
</section>
```

- [ ] **Step 7: Render trace sections**

In `app.js`, add:

```javascript
function renderTraceSections(result) {
  const traceEvents = result.trace_events || [];
  renderTraceList('passed-checks-list', traceEvents.filter((event) => event.status === 'passed' && event.scanner !== 'api_intelligence'));
  renderTraceList('api-intelligence-trace-list', traceEvents.filter((event) => event.scanner === 'api_intelligence'));
  renderTraceList('scan-trace-list', traceEvents);
}

function renderTraceList(containerId, events) {
  const container = document.getElementById(containerId);
  if (!container) return;
  if (!events.length) {
    container.innerHTML = '<p class="empty-state">No trace entries recorded for this section.</p>';
    return;
  }
  container.innerHTML = events.map(renderTraceCard).join('');
}

function renderTraceCard(event) {
  const actions = event.actions || [];
  const evidence = actions.length ? `<pre>${escapeHtml(JSON.stringify(actions, null, 2))}</pre>` : '';
  return `
    <article class="trace-card trace-${escapeHtml(event.status || 'unknown')}">
      <div class="trace-card-header">
        <strong>${escapeHtml(event.check_name || event.scanner || 'Trace event')}</strong>
        <span>${escapeHtml(event.status || '')}</span>
      </div>
      <p>${escapeHtml(event.common_exploit || '')}</p>
      <p><strong>Target:</strong> ${escapeHtml(event.target || '')}</p>
      <p><strong>Observed:</strong> ${escapeHtml(event.observed_behavior || '')}</p>
      <p><strong>Verdict:</strong> ${escapeHtml(event.verdict_reason || '')}</p>
      ${event.recommendation ? `<p><strong>Recommendation:</strong> ${escapeHtml(event.recommendation)}</p>` : ''}
      ${evidence}
    </article>
  `;
}
```

Call `renderTraceSections(result)` in the existing results render flow.

- [ ] **Step 8: Add CSS**

In `dashboard.css`, add:

```css
.trace-list {
  display: grid;
  gap: 12px;
}

.trace-card {
  border: 1px solid var(--border-color, #26313f);
  border-radius: 8px;
  padding: 12px;
  background: rgba(10, 16, 24, 0.72);
}

.trace-card-header {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
}

.trace-card pre {
  max-height: 320px;
  overflow: auto;
  padding: 10px;
  border-radius: 6px;
  background: #05080d;
  white-space: pre-wrap;
}

.control-hint,
.empty-state {
  color: var(--muted-text, #8b9bb0);
  font-size: 0.9rem;
}
```

- [ ] **Step 9: Run frontend tests**

Run:

```powershell
python -m pytest tests/test_server/test_frontend_static_contracts.py -q
```

Expected: tests pass.

- [ ] **Step 10: Commit**

```powershell
git add -- vibe_iterator/server/static/index.html vibe_iterator/server/static/results.html vibe_iterator/server/static/js/app.js vibe_iterator/server/static/css/dashboard.css tests/test_server/test_frontend_static_contracts.py
git commit -m "feat: show scan trace in dashboard"
```

---

### Task 10: Add Trace Sections To Exported Report

**Files:**
- Modify: `vibe_iterator/report/generator.py`
- Modify: `vibe_iterator/report/templates/report.html.j2`
- Test: `tests/test_report/test_generator.py`

- [ ] **Step 1: Write failing report test**

Add to `tests/test_report/test_generator.py`:

```python
def test_report_includes_trace_sections(sample_scan_result):
    sample_scan_result.trace_events = [
        {
            "scanner": "rate_limit_check",
            "check_name": "Login burst",
            "check_family": "Rate Limiting",
            "target": "POST /api/auth/login",
            "status": "passed",
            "security_expectation": "429 by attempt 6.",
            "common_exploit": "Credential stuffing burst",
            "actions": [{"label": "attempt 6", "response": {"status": 429, "json": {"error": "rate limited"}}}],
            "observed_behavior": "Received HTTP 429 with Retry-After on attempt 6.",
            "verdict_reason": "Rate limit active.",
            "recommendation": None,
        },
        {
            "scanner": "api_intelligence",
            "check_name": "Aggressive route candidate probe",
            "check_family": "API Inventory",
            "target": "POST /api/auth/verify",
            "status": "skipped",
            "security_expectation": "Only real endpoints enter inventory.",
            "common_exploit": "Route brute-force API surface discovery",
            "actions": [],
            "observed_behavior": "Received HTTP 404.",
            "verdict_reason": "Candidate rejected.",
            "recommendation": None,
        },
    ]
    sample_scan_result.trace_summary = {"total": 2, "passed": 1, "skipped": 1, "failed": 0, "inconclusive": 0, "error": 0}

    html = generate(sample_scan_result)

    assert "Passed Checks" in html
    assert "API Intelligence Trace" in html
    assert "Scan Trace Appendix" in html
    assert "Credential stuffing burst" in html
    assert "rate limited" in html
```

- [ ] **Step 2: Run test to verify failure**

Run:

```powershell
python -m pytest tests/test_report/test_generator.py::test_report_includes_trace_sections -q
```

Expected: fails because template does not include trace sections.

- [ ] **Step 3: Pass trace groupings to template**

In `vibe_iterator/report/generator.py`, before rendering:

```python
    trace_events = getattr(result, "trace_events", []) or []
    trace_sections = {
        "passed": [event for event in trace_events if event.get("status") == "passed" and event.get("scanner") != "api_intelligence"],
        "api_intelligence": [event for event in trace_events if event.get("scanner") == "api_intelligence"],
        "skipped_inconclusive_errors": [
            event for event in trace_events
            if event.get("status") in {"skipped", "inconclusive", "error"} and event.get("scanner") != "api_intelligence"
        ],
        "all": trace_events,
    }
```

Add `trace_sections=trace_sections` and `trace_summary=getattr(result, "trace_summary", {})` to template context.

- [ ] **Step 4: Render trace sections in Jinja template**

In `vibe_iterator/report/templates/report.html.j2`, add after findings:

```jinja2
<section class="section">
  <h2>Passed Checks</h2>
  {% if trace_sections.passed %}
    {% for event in trace_sections.passed %}
      <div class="finding-card">
        <h3>{{ event.check_name }}</h3>
        <p><strong>Common check:</strong> {{ event.common_exploit }}</p>
        <p><strong>Target:</strong> {{ event.target }}</p>
        <p><strong>Observed behavior:</strong> {{ event.observed_behavior }}</p>
        <p><strong>Why it passed:</strong> {{ event.verdict_reason }}</p>
      </div>
    {% endfor %}
  {% else %}
    <p>No passed checks were recorded.</p>
  {% endif %}
</section>

<section class="section">
  <h2>API Intelligence Trace</h2>
  {% for event in trace_sections.api_intelligence %}
    <div class="finding-card">
      <h3>{{ event.check_name }}</h3>
      <p><strong>Status:</strong> {{ event.status }}</p>
      <p><strong>Target:</strong> {{ event.target }}</p>
      <p><strong>Observed behavior:</strong> {{ event.observed_behavior }}</p>
      <p><strong>Verdict:</strong> {{ event.verdict_reason }}</p>
    </div>
  {% else %}
    <p>No API Intelligence trace entries were recorded.</p>
  {% endfor %}
</section>

<section class="section">
  <h2>Skipped / Inconclusive / Errors</h2>
  {% for event in trace_sections.skipped_inconclusive_errors %}
    <div class="finding-card">
      <h3>{{ event.check_name }}</h3>
      <p><strong>Status:</strong> {{ event.status }}</p>
      <p><strong>Target:</strong> {{ event.target }}</p>
      <p><strong>Reason:</strong> {{ event.verdict_reason }}</p>
    </div>
  {% else %}
    <p>No skipped, inconclusive, or error trace entries were recorded.</p>
  {% endfor %}
</section>

<section class="section">
  <h2>Scan Trace Appendix</h2>
  {% for event in trace_sections.all %}
    <details class="finding-card">
      <summary>{{ event.scanner }} - {{ event.check_name }} - {{ event.status }}</summary>
      <p><strong>Security expectation:</strong> {{ event.security_expectation }}</p>
      <p><strong>Common exploit/probe:</strong> {{ event.common_exploit }}</p>
      <p><strong>Observed:</strong> {{ event.observed_behavior }}</p>
      <p><strong>Verdict:</strong> {{ event.verdict_reason }}</p>
      {% if event.recommendation %}
        <p><strong>Recommendation:</strong> {{ event.recommendation }}</p>
      {% endif %}
      <pre>{{ event.actions | tojson(indent=2) }}</pre>
    </details>
  {% else %}
    <p>No scan trace entries were recorded.</p>
  {% endfor %}
</section>
```

If the existing template does not have a `tojson` filter available, use:

```jinja2
<pre>{{ event.actions }}</pre>
```

and add a report test that accepts Python-dict rendering.

- [ ] **Step 5: Run report tests**

Run:

```powershell
python -m pytest tests/test_report/test_generator.py -q
```

Expected: tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -- vibe_iterator/report/generator.py vibe_iterator/report/templates/report.html.j2 tests/test_report/test_generator.py
git commit -m "feat: include scan trace in reports"
```

---

### Task 11: Add Documentation For Timing And Trace Reports

**Files:**
- Modify: `README.md`
- Modify: `docs/CONFIG.md`
- Modify: `docs/SCANNERS.md`
- Test: `tests/test_docs/test_encoding.py`

- [ ] **Step 1: Update README**

Add a section near API Intelligence:

```markdown
### Scan Trace And Audit Evidence

Vibe Iterator records a scan trace for tested checks, including findings, passed checks, skipped checks, inconclusive checks, and scanner errors. Trace entries explain the common exploit or probe that was attempted, the request/response evidence captured, the observed behavior, and the verdict. Recommendations are shown only for failed checks that produced findings.

The dashboard and exported HTML report include Passed Checks, API Intelligence Trace, Skipped/Inconclusive checks, and a Scan Trace Appendix with redacted JSON evidence.
```

- [ ] **Step 2: Update docs/CONFIG.md**

Document:

```markdown
## Scan Timing

`scan_timing.profile` controls crawl and probe pacing:

- `fast`: quickest local feedback
- `balanced`: default, waits long enough for ordinary page/network activity
- `thorough`: slower audit mode for richer capture
- `custom`: uses explicit timing values

Fields:

- `page_load_wait_seconds`
- `between_pages_seconds`
- `between_scanners_seconds`
- `between_active_probes_ms`
- `request_timeout_seconds`
- `capture_network_idle_seconds`
```

- [ ] **Step 3: Update docs/SCANNERS.md**

Add scanner author guidance:

```markdown
## Scan Trace Guidance

Scanners that actively test behavior should record trace entries for failed, passed, skipped, and inconclusive checks. A trace entry must include the common exploit/probe, security expectation, target, observed behavior, verdict reason, and redacted request/response evidence when available. Only failed trace entries should include remediation recommendations.
```

- [ ] **Step 4: Run docs encoding test**

Run:

```powershell
python -m pytest tests/test_docs/test_encoding.py -q
```

Expected: `1 passed`.

- [ ] **Step 5: Commit**

```powershell
git add -- README.md docs/CONFIG.md docs/SCANNERS.md
git commit -m "docs: document scan trace audit reports"
```

---

### Task 12: Final Verification Gate

**Files:**
- No new files

- [ ] **Step 1: Run focused tests**

Run:

```powershell
python -m pytest tests/test_evidence/test_trace.py tests/test_engine/test_scan_trace.py tests/test_config.py tests/test_crawler/test_navigator.py tests/test_scanners/test_rate_limit_check.py tests/test_api_inventory.py tests/test_server/test_routes.py tests/test_server/test_frontend_static_contracts.py tests/test_report/test_generator.py -q
```

Expected: all selected tests pass.

- [ ] **Step 2: Run scanner exposure gate**

Run:

```powershell
python scripts/check_scanner_exposure.py
```

Expected JSON fields:

```json
{
  "registered": 30,
  "preset_names": 30,
  "missing_from_presets": [],
  "missing_meta": [],
  "metadata_gaps": {}
}
```

- [ ] **Step 3: Run full suite**

Run:

```powershell
python -m pytest -q
```

Expected: all tests pass. The opt-in Selenium e2e tests remain skipped unless `VIBE_ITERATOR_RUN_E2E_SMOKE=1` is set.

- [ ] **Step 4: Inspect git status**

Run:

```powershell
git status --short --branch
```

Expected: only known local generated files remain untracked:

```text
?? docs/results.md
?? graphify-out/
?? vibe-iterator.discovered.yaml
```

- [ ] **Step 5: Confirm there are no unstaged tracked changes**

Run:

```powershell
git diff --exit-code
```

Expected: exit code 0 and no diff output. If this command prints tracked changes, stop and review the exact files before deciding whether they belong in the previous task's commit. Do not stage `docs/results.md`, `graphify-out/`, or `vibe-iterator.discovered.yaml`.

---

## Spec Coverage Review

- Full trace for all tested checks: Tasks 2, 3, 4, 6, 7, 9, 10.
- Passed checks included: Tasks 2, 6, 9, 10.
- Skipped/inconclusive/error states included: Tasks 2, 6, 9, 10.
- API Intelligence as first-class trace producer: Task 7 and Task 10.
- Common exploit narrative: Task 2 model fields, Task 6 rate-limit pilot, Task 7 API Intelligence, Task 10 report rendering.
- Recommendations only on failure: Task 2 enforces recommendation stripping for non-failed events.
- Timing and slower scan pacing: Tasks 1, 5, 8, 9.
- Live GUI logs: Task 9.
- Redacted raw JSON/request/response evidence: Tasks 2, 6, 10.
- Exported report sections: Task 10.
- Documentation: Task 11.

## Execution Notes

- Implement tasks in order. Later tasks depend on fields and helpers from earlier tasks.
- Commit after each task to preserve the user's requested commit trail.
- Keep the first implementation slice focused on timing, shared trace model, rate-limit traces, API Intelligence traces, dashboard/report visibility, and docs.
- Migrate additional scanners after this plan lands and field testing confirms the trace model is pleasant to read.
