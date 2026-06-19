"""Per-run diagnostic log files for scan troubleshooting."""

from __future__ import annotations

import json
import logging
import re
import threading
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)\b(token|password|passwd|secret|authorization|cookie|api[_-]?key)\s*[:=]\s*([^\s,;]+)"
)
_SENSITIVE_KEY_PARTS = (
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "anon_key",
    "supabase_anon_key",
)


class RunLogger:
    """Writes a readable, redacted diagnostic log for one scan run."""

    def __init__(
        self,
        *,
        scan_id: str,
        stage: str,
        target: str,
        logs_dir: str | Path,
    ) -> None:
        self.scan_id = scan_id
        self.stage = stage
        self.target = target
        self._lock = threading.RLock()
        self._closed = False

        logs_path = Path(logs_dir)
        logs_path.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        short_id = _safe_filename(scan_id)[:12] or "scan"
        self.path = logs_path / f"scan-{stamp}-{short_id}.log"
        self._file = self.path.open("a", encoding="utf-8", buffering=1)

        self._write_raw("# Vibe Iterator diagnostic log")
        self._write_raw(f"# scan_id={scan_id}")
        self._write_raw(f"# stage={stage}")
        self._write_raw(f"# target={_redact_string(target)}")
        self._write_raw("")

    def log_event(self, event_type: str, data: dict[str, Any]) -> None:
        """Append a scan event line with scanner attribution when available."""
        redacted = redact_value(data)
        level = _event_level(event_type, redacted)
        scanner = _scanner_name(redacted)
        summary = _event_summary(event_type, redacted)
        payload = json.dumps(redacted, sort_keys=True, default=str)
        self._write_line(
            level=level,
            source=scanner,
            message=f"{event_type} - {summary} | data={payload}",
        )

    @contextmanager
    def attach_python_logging(self) -> Iterator[None]:
        """Mirror vibe_iterator logger records into this run log."""
        handler = _RunLogHandler(self)
        handler.setLevel(logging.INFO)
        app_logger = logging.getLogger("vibe_iterator")
        previous_level = app_logger.level
        app_logger.addHandler(handler)
        app_logger.setLevel(logging.INFO)
        try:
            yield
        finally:
            app_logger.removeHandler(handler)
            app_logger.setLevel(previous_level)

    def write_python_record(self, record: logging.LogRecord) -> None:
        source = record.name
        if record.exc_info:
            message = f"{record.getMessage()}\n{logging.Formatter().formatException(record.exc_info)}"
        else:
            message = record.getMessage()
        self._write_line(record.levelname, source, _redact_string(message))

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._file.close()

    def _write_line(self, level: str, source: str, message: str) -> None:
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        self._write_raw(f"[{timestamp}] [{level}] [{source}] {message}")

    def _write_raw(self, text: str) -> None:
        with self._lock:
            if self._closed:
                return
            self._file.write(text + "\n")


class _RunLogHandler(logging.Handler):
    def __init__(self, run_logger: RunLogger) -> None:
        super().__init__()
        self._run_logger = run_logger

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._run_logger.write_python_record(record)
        except Exception:
            self.handleError(record)


def redact_value(value: Any) -> Any:
    """Return a copy of value with common secrets and emails masked."""
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                redacted[key_text] = _redact_sensitive_scalar(item, key_text)
            else:
                redacted[key_text] = redact_value(item)
        return redacted
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return _redact_string(value)
    return value


def _redact_sensitive_scalar(value: Any, key: str) -> str:
    if "authorization" in key.lower() and isinstance(value, str) and value.lower().startswith("bearer "):
        return "Bearer ***"
    return "***"


def _redact_string(text: str) -> str:
    text = _BEARER_RE.sub("Bearer ***", text)
    text = _KEY_VALUE_SECRET_RE.sub(lambda match: f"{match.group(1)}=***", text)
    return _EMAIL_RE.sub(lambda match: f"{match.group(1)}***@{match.group(2)}", text)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _event_level(event_type: str, data: dict[str, Any]) -> str:
    level = str(data.get("level", "")).upper()
    if level in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        return level
    if event_type == "scan_error":
        return "ERROR"
    if event_type in {"scanner_skipped", "scan_cancelled"}:
        return "WARNING"
    return "INFO"


def _scanner_name(data: dict[str, Any]) -> str:
    scanner = data.get("scanner_name") or data.get("scanner") or data.get("source")
    if scanner:
        return str(scanner)
    return "scan"


def _event_summary(event_type: str, data: dict[str, Any]) -> str:
    for key in ("message", "error", "title", "url", "target"):
        value = data.get(key)
        if value:
            return str(value)
    if event_type == "scanner_completed":
        return f"outcome={data.get('outcome')} findings={data.get('findings_count')}"
    if event_type == "scan_completed":
        return f"findings={data.get('total_findings')} score={data.get('score')}"
    return "event recorded"


def _safe_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip(".-")
