"""Scan trace evidence models and redaction helpers."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from os import PathLike, fspath
from re import Pattern
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

REDACTED = "[REDACTED]"

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_LOOSE_PARAM_RE = re.compile(r"(?P<prefix>[?&#]|\b)(?P<name>[A-Za-z0-9_.-]+)=(?P<value>[^&#\s]*)")
_SENSITIVE_KEY_PARTS = (
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "code",
    "csrf",
    "password",
    "passwd",
    "secret",
    "session",
    "anon_key",
    "servicerolekey",
    "service_role_key",
    "service_key",
    "supabaseanonkey",
    "supabaseservicerolekey",
    "supabase_anon_key",
    "supabasekey",
    "supabase_key",
    "supabase_service_role_key",
    "supabase_service_key",
    "token",
)
_EXACT_SENSITIVE_KEYS = {"code"}


class TraceStatus(str, Enum):
    """Outcome for a scan trace event."""

    FAILED = "failed"
    PASSED = "passed"
    SKIPPED = "skipped"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


@dataclass(frozen=True)
class TraceAction:
    """One observed action within a scan trace."""

    label: str
    request: Any | None = None
    response: Any | None = None
    duration_ms: float | int | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe, redacted representation."""
        return {
            "label": redact_value(self.label),
            "request": redact_value(_json_safe(self.request)),
            "response": redact_value(_json_safe(self.response)),
            "duration_ms": self.duration_ms,
            "note": redact_value(self.note),
        }


@dataclass(frozen=True)
class ScanTraceEvent:
    """Structured trace for a single scanner check."""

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
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe trace event dictionary."""
        status = _coerce_status(self.status)
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "scanner": redact_value(self.scanner),
            "check_name": redact_value(self.check_name),
            "check_family": redact_value(self.check_family),
            "target": redact_value(self.target),
            "target_url": redact_value(self.target_url),
            "status": status.value,
            "security_expectation": redact_value(self.security_expectation),
            "common_exploit": redact_value(self.common_exploit),
            "observed_behavior": redact_value(self.observed_behavior),
            "verdict_reason": redact_value(self.verdict_reason),
            "actions": [action.to_dict() for action in self.actions],
            "recommendation": (
                redact_value(self.recommendation) if status is TraceStatus.FAILED else None
            ),
            "finding_id": self.finding_id,
            "metadata": redact_value(_json_safe(self.metadata)),
        }


class TraceRecorder:
    """Append-only in-memory recorder for scan trace events."""

    def __init__(self) -> None:
        self._events: list[ScanTraceEvent] = []

    def record(self, **kwargs: Any) -> ScanTraceEvent:
        """Create and append a trace event."""
        event = ScanTraceEvent(**kwargs)
        self.add(event)
        return event

    def add(self, event: ScanTraceEvent) -> ScanTraceEvent:
        """Append an existing trace event."""
        self._events.append(event)
        return event

    def events(self) -> tuple[ScanTraceEvent, ...]:
        """Return recorded events without exposing the mutable list."""
        return tuple(self._events)

    def to_list(self) -> list[dict[str, Any]]:
        """Return all events as JSON-safe dictionaries."""
        return [event.to_dict() for event in self._events]

    def summary(self) -> dict[str, int]:
        """Return total and per-status counts."""
        counts = {status.value: 0 for status in TraceStatus}
        for event in self._events:
            counts[_coerce_status(event.status).value] += 1
        return {"total": len(self._events), **counts}


def redact_value(value: Any, key: str | None = None) -> Any:
    """Recursively redact sensitive values while preserving safe structure."""
    if _is_sensitive_key(key):
        return REDACTED

    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for item_key, item_value in value.items():
            safe_key = _redacted_json_key(item_key)
            redacted[safe_key] = redact_value(item_value, safe_key)
        return redacted

    if isinstance(value, list):
        return [redact_value(item) for item in value]

    if isinstance(value, tuple):
        return [redact_value(item) for item in value]

    if isinstance(value, str):
        return _mask_emails(_sanitize_url(_JWT_RE.sub(REDACTED, value)), _EMAIL_RE)

    converted = _json_safe(value)
    return converted if converted is value else redact_value(converted)


def _coerce_status(status: TraceStatus | str) -> TraceStatus:
    if isinstance(status, TraceStatus):
        return status
    return TraceStatus(status)


def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    normalized = key.lower().replace("-", "_")
    compact = normalized.replace("_", "")
    if normalized in _EXACT_SENSITIVE_KEYS or compact in _EXACT_SENSITIVE_KEYS:
        return True
    return any(
        part in normalized or part.replace("_", "") in compact
        for part in _SENSITIVE_KEY_PARTS
        if part not in _EXACT_SENSITIVE_KEYS
    )


def _mask_emails(value: str, email_re: Pattern[str]) -> str:
    return email_re.sub(lambda match: f"{match.group(1)}***{match.group(3)}", value)


def _sanitize_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return _sanitize_loose_url_params(value)

    if not parsed.query and not parsed.fragment:
        return _sanitize_loose_url_params(value)

    query = _sanitize_url_params(parsed.query)
    fragment = _sanitize_url_fragment(parsed.fragment)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, fragment))


def _sanitize_url_fragment(fragment: str) -> str:
    if "=" not in fragment:
        return fragment

    if "?" in fragment:
        prefix, params = fragment.split("?", 1)
        return f"{prefix}?{_sanitize_url_params(params)}"

    return _sanitize_url_params(fragment)


def _sanitize_url_params(params: str) -> str:
    if not params:
        return params

    redacted_pairs = [
        (name, REDACTED if _is_sensitive_key(name) else value)
        for name, value in parse_qsl(params, keep_blank_values=True)
    ]
    return urlencode(redacted_pairs)


def _sanitize_loose_url_params(value: str) -> str:
    return _LOOSE_PARAM_RE.sub(_redact_loose_param, value)


def _redact_loose_param(match: re.Match[str]) -> str:
    if not _is_sensitive_key(match.group("name")):
        return match.group(0)
    suffix = match.group("value")[len(match.group("value").rstrip(".,;:!?")):]
    return f"{match.group('prefix')}{match.group('name')}={REDACTED}{suffix}"


def _json_safe(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {_json_safe_key(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, PathLike):
        return fspath(value)
    return f"{value.__class__.__module__}.{value.__class__.__qualname__}"


def _json_safe_key(key: Any) -> str:
    safe_key = _json_safe(key)
    if isinstance(safe_key, str):
        return safe_key
    if safe_key is None or isinstance(safe_key, (int, float, bool)):
        return str(safe_key)
    return f"{safe_key.__class__.__module__}.{safe_key.__class__.__qualname__}"


def _redacted_json_key(key: Any) -> str:
    redacted = redact_value(_json_safe_key(key))
    return redacted if isinstance(redacted, str) else str(redacted)
