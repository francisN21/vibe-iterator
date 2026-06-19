"""Tests for per-run diagnostic logging."""

from __future__ import annotations

import logging

from vibe_iterator.diagnostics.run_logger import RunLogger


def test_run_logger_writes_redacted_timestamped_events(tmp_path) -> None:
    run_logger = RunLogger(
        scan_id="scan-123456789",
        stage="all",
        target="https://example.com",
        logs_dir=tmp_path,
    )

    try:
        run_logger.log_event(
            "scanner_progress",
            {
                "scanner_name": "auth_check",
                "message": "Authenticating as user@example.com",
                "Authorization": "Bearer secret-token-value",
                "password": "super-secret",
            },
        )
    finally:
        run_logger.close()

    log_text = run_logger.path.read_text(encoding="utf-8")
    assert run_logger.path.parent == tmp_path
    assert run_logger.path.name.startswith("scan-")
    assert "[INFO]" in log_text
    assert "[auth_check]" in log_text
    assert "scanner_progress" in log_text
    assert "Bearer ***" in log_text
    assert "super-secret" not in log_text
    assert "user@example.com" not in log_text


def test_run_logger_captures_vibe_iterator_python_logs(tmp_path) -> None:
    run_logger = RunLogger(
        scan_id="scan-logging",
        stage="dev",
        target="http://localhost:3000",
        logs_dir=tmp_path,
    )

    try:
        with run_logger.attach_python_logging():
            logging.getLogger("vibe_iterator.scanners.fixture").warning(
                "Probe failed with token=%s",
                "plain-secret-token",
            )
    finally:
        run_logger.close()

    log_text = run_logger.path.read_text(encoding="utf-8")
    assert "[WARNING]" in log_text
    assert "vibe_iterator.scanners.fixture" in log_text
    assert "Probe failed" in log_text
    assert "plain-secret-token" not in log_text
