"""Tests for REST API routes — start scan, results, 409 guard, config, mark."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from vibe_iterator.config import load_config
from vibe_iterator.engine.runner import ScannerResult, ScanResult
from vibe_iterator.scanners.base import Finding, Severity
from vibe_iterator.server.app import create_app

# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #

def _make_config(target: str = "http://localhost:3000") -> MagicMock:
    cfg = MagicMock()
    cfg.target = target
    cfg.test_email = "test@example.com"
    cfg.test_password = "pass"
    cfg.test_email_2 = None
    cfg.test_password_2 = None
    cfg.pages = ["/", "/dashboard"]
    cfg.port = 3001
    cfg.second_account_configured = False
    cfg.stack.backend = "supabase"
    cfg.stack.auth = "supabase-auth"
    cfg.stack.storage = "supabase"
    cfg.stack.detection_source = "manually-configured"
    cfg.api_intelligence.mode = "auto"
    cfg.abuse_rate_limit.mode = "auto"
    cfg.scan_timing.profile = "balanced"
    cfg.scan_timing.page_load_wait_seconds = 3.0
    cfg.scan_timing.between_pages_seconds = 1.0
    cfg.scan_timing.between_scanners_seconds = 1.0
    cfg.scan_timing.between_active_probes_ms = 500
    cfg.scan_timing.request_timeout_seconds = 8.0
    cfg.scan_timing.capture_network_idle_seconds = 2.0
    cfg.scanners_for_stage.return_value = ["data_leakage", "auth_check"]
    cfg.stages = {
        "dev": ["data_leakage", "auth_check"],
        "pre-deploy": ["data_leakage", "auth_check"],
    }
    return cfg


def _make_scan_result(status: str = "completed") -> ScanResult:
    import uuid
    from datetime import datetime, timezone
    return ScanResult(
        scan_id=str(uuid.uuid4()),
        stage="dev",
        target="http://localhost:3000",
        status=status,
        started_at=datetime.now(timezone.utc).isoformat(),
        completed_at=datetime.now(timezone.utc).isoformat() if status != "running" else None,
        findings=[],
        scanner_results=[
            ScannerResult(scanner_name="data_leakage", status="passed", findings_count=0, duration_seconds=1.2),
        ],
        finding_marks=[],
        score=100,
        score_grade="A",
        duration_seconds=3.5,
        pages_crawled=[{"url": "http://localhost:3000/", "status_code": 200}],
        requests_captured={"total": 12, "GET": 10, "POST": 2, "PUT": 0, "DELETE": 0, "PATCH": 0},
        stack_detected="supabase",
        stack_detection_source="manually-configured",
        second_account_used=False,
        scanner_overrides_applied=None,
    )


async def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


# --------------------------------------------------------------------------- #
# Health                                                                      #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_health_endpoint() -> None:
    app = create_app(_make_config())
    async with await _client(app) as c:
        r = await c.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


# --------------------------------------------------------------------------- #
# Config endpoint                                                              #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_config_endpoint_returns_target() -> None:
    app = create_app(_make_config(target="http://localhost:3000"))
    async with await _client(app) as c:
        r = await c.get("/api/config")
    assert r.status_code == 200
    data = r.json()
    assert data["target"] == "http://localhost:3000"
    assert "stages" in data
    assert data["second_account_configured"] is False


@pytest.mark.asyncio
async def test_config_endpoint_masks_email() -> None:
    app = create_app(_make_config())
    async with await _client(app) as c:
        r = await c.get("/api/config")
    data = r.json()
    assert "***" in data["test_email_masked"]
    assert "test@example.com" not in data["test_email_masked"]


@pytest.mark.asyncio
async def test_config_endpoint_includes_scanner_risk_metadata() -> None:
    app = create_app(_make_config())

    async with await _client(app) as c:
        r = await c.get("/api/config")

    assert r.status_code == 200
    scanners = r.json()["stages"]["dev"]["scanners"]
    leakage = next(s for s in scanners if s["name"] == "data_leakage")
    auth = next(s for s in scanners if s["name"] == "auth_check")
    assert leakage["mutates_state"] is False
    assert leakage["risk_level"] == "low"
    assert auth["mutates_state"] is False
    assert auth["risk_level"] == "medium"


@pytest.mark.asyncio
async def test_config_endpoint_includes_scan_timing() -> None:
    app = create_app(_make_config())

    async with await _client(app) as c:
        r = await c.get("/api/config")

    assert r.status_code == 200
    timing = r.json()["scan_timing"]
    assert timing["profile"] in {"fast", "balanced", "thorough", "custom"}
    assert timing["between_active_probes_ms"] == 500
    assert timing["profiles"] == ["fast", "balanced", "thorough", "custom"]


@pytest.mark.asyncio
async def test_config_endpoint_exposes_safe_live_stage_metadata() -> None:
    cfg = _make_config()
    cfg.stages = {
        "safe-live": [
            "data_leakage",
            "api_key_exposure",
            "cors_check",
            "info_disclosure",
            "open_redirect_check",
            "websocket_check",
        ],
    }
    app = create_app(cfg)

    async with await _client(app) as c:
        r = await c.get("/api/config")

    assert r.status_code == 200
    stage = r.json()["stages"]["safe-live"]
    assert stage["label"] == "SAFE LIVE"
    assert stage["tag"] == "Smoke-safe"
    assert [s["name"] for s in stage["scanners"]] == cfg.stages["safe-live"]
    assert all(s["risk_level"] == "low" for s in stage["scanners"])
    assert all(s["mutates_state"] is False for s in stage["scanners"])


@pytest.mark.asyncio
async def test_config_endpoint_marks_firebase_stage_unavailable_for_non_firebase_stack() -> None:
    cfg = _make_config()
    cfg.stack.backend = "supabase"
    cfg.stages = {
        "firebase": [
            "firebase_firestore",
            "firebase_rtdb",
            "firebase_storage",
            "firebase_auth",
            "firebase_functions",
        ],
    }
    app = create_app(cfg)

    async with await _client(app) as c:
        r = await c.get("/api/config")

    assert r.status_code == 200
    scanners = r.json()["stages"]["firebase"]["scanners"]
    assert [s["name"] for s in scanners] == cfg.stages["firebase"]
    assert all(s["available"] is False for s in scanners)
    assert all("Requires firebase stack" in s["skip_reason"] for s in scanners)
    assert scanners[0]["label"] == "Firestore Rules"


# --------------------------------------------------------------------------- #
# Start scan                                                                   #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_start_scan_returns_started() -> None:
    app = create_app(_make_config())

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post("/api/scan/start", json={"stage": "dev"})

    assert r.status_code == 200
    assert r.json()["status"] == "started"
    assert r.json()["stage"] == "dev"
    assert r.json()["scan_id"]


@pytest.mark.asyncio
async def test_start_scan_accepts_default_firebase_stage(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "test@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pass")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")
    env_path = tmp_path / "empty.env"
    env_path.write_text("", encoding="utf-8")
    config = load_config(env_path=env_path, yaml_path=tmp_path / "missing.yaml")
    config.stack.backend = "firebase"
    app = create_app(config)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={
                    "stage": "firebase",
                    "scanner_overrides": ["firebase_auth", "firebase_storage"],
                },
            )

    assert r.status_code == 200
    assert r.json()["stage"] == "firebase"
    MockRunner.assert_called_once()
    assert MockRunner.call_args.kwargs["scanner_overrides"] == ["firebase_auth", "firebase_storage"]


@pytest.mark.asyncio
async def test_start_scan_accepts_api_intelligence_mode_override() -> None:
    cfg = _make_config()
    app = create_app(cfg)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "api_intelligence_mode": "safe"},
            )

    assert r.status_code == 200
    MockRunner.assert_called_once()
    passed_config = MockRunner.call_args.args[0]
    assert passed_config.api_intelligence.mode == "safe"


@pytest.mark.asyncio
async def test_start_scan_accepts_abuse_rate_limit_mode_override() -> None:
    cfg = _make_config()
    app = create_app(cfg)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "abuse_rate_limit_mode": "safe"},
            )

    assert r.status_code == 200
    MockRunner.assert_called_once()
    passed_config = MockRunner.call_args.args[0]
    assert passed_config.abuse_rate_limit.mode == "safe"


@pytest.mark.asyncio
async def test_start_scan_accepts_timing_profile() -> None:
    cfg = _make_config()
    app = create_app(cfg)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "scan_timing_profile": "thorough"},
            )

    assert r.status_code == 200
    passed_config = MockRunner.call_args.args[0]
    assert passed_config.scan_timing.profile == "thorough"
    assert passed_config.scan_timing.page_load_wait_seconds == 5.0
    assert passed_config.scan_timing.between_active_probes_ms == 750


@pytest.mark.asyncio
async def test_start_scan_merges_extra_pages_for_single_run() -> None:
    cfg = _make_config(target="https://sharkyspestcontrolbayarea.com")
    app = create_app(cfg)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={
                    "stage": "dev",
                    "extra_pages": [
                        "/signup",
                        "contact",
                        "https://sharkyspestcontrolbayarea.com/pricing?utm=scan",
                    ],
                },
            )

    assert r.status_code == 200
    run_config = MockRunner.call_args.args[0]
    assert run_config is not cfg
    assert run_config.pages == ["/", "/dashboard", "/signup", "/contact", "/pricing"]
    assert cfg.pages == ["/", "/dashboard"]


@pytest.mark.asyncio
async def test_start_scan_rejects_external_extra_page() -> None:
    cfg = _make_config(target="https://sharkyspestcontrolbayarea.com")
    app = create_app(cfg)

    async with await _client(app) as c:
        r = await c.post(
            "/api/scan/start",
            json={
                "stage": "dev",
                "extra_pages": ["https://evil.example/signup"],
            },
        )

    assert r.status_code == 400
    assert "extra_pages" in r.json()["detail"]
    assert "same-origin" in r.json()["detail"]


@pytest.mark.asyncio
async def test_start_scan_rejects_invalid_api_intelligence_mode() -> None:
    app = create_app(_make_config())

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "api_intelligence_mode": "reckless"},
            )

    assert r.status_code == 400
    assert "api_intelligence_mode" in r.json()["detail"]
    assert "auto" in r.json()["detail"]
    MockRunner.assert_not_called()


@pytest.mark.asyncio
async def test_start_scan_rejects_invalid_abuse_rate_limit_mode() -> None:
    app = create_app(_make_config())

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "abuse_rate_limit_mode": "reckless"},
            )

    assert r.status_code == 400
    assert "abuse_rate_limit_mode" in r.json()["detail"]
    MockRunner.assert_not_called()


@pytest.mark.asyncio
async def test_start_scan_rejects_invalid_timing_profile() -> None:
    app = create_app(_make_config())

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "scan_timing_profile": "reckless"},
            )

    assert r.status_code == 400
    assert "scan_timing_profile" in r.json()["detail"]
    assert "thorough" in r.json()["detail"]
    MockRunner.assert_not_called()


@pytest.mark.asyncio
async def test_start_scan_409_when_running() -> None:
    app = create_app(_make_config())

    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="running")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.post("/api/scan/start", json={"stage": "dev"})

    assert r.status_code == 409


@pytest.mark.asyncio
async def test_start_scan_400_unknown_stage() -> None:
    cfg = _make_config()
    cfg.scanners_for_stage.return_value = []
    app = create_app(cfg)

    async with await _client(app) as c:
        r = await c.post("/api/scan/start", json={"stage": "nonexistent"})

    assert r.status_code == 400


@pytest.mark.asyncio
async def test_start_scan_400_invalid_scanner_override() -> None:
    app = create_app(_make_config())

    async with await _client(app) as c:
        r = await c.post(
            "/api/scan/start",
            json={"stage": "dev", "scanner_overrides": ["not_a_scanner"]},
        )

    assert r.status_code == 400
    assert "Invalid scanner_overrides" in r.json()["detail"]


@pytest.mark.asyncio
async def test_start_scan_400_empty_scanner_override() -> None:
    app = create_app(_make_config())

    async with await _client(app) as c:
        r = await c.post(
            "/api/scan/start",
            json={"stage": "dev", "scanner_overrides": []},
        )

    assert r.status_code == 400
    assert "at least one scanner" in r.json()["detail"]


# --------------------------------------------------------------------------- #
# Cancel scan                                                                  #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_cancel_no_active_scan_returns_404() -> None:
    app = create_app(_make_config())
    async with await _client(app) as c:
        r = await c.delete("/api/scan/active")
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_cancel_running_scan_returns_ok() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="running")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.delete("/api/scan/active")

    assert r.status_code == 200
    assert r.json()["status"] == "cancellation_requested"
    mock_runner.cancel.assert_called_once()


# --------------------------------------------------------------------------- #
# Results                                                                      #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_get_results_no_scan_returns_404() -> None:
    app = create_app(_make_config())
    async with await _client(app) as c:
        r = await c.get("/api/scan/results")
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_get_results_returns_serialized_result() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="completed")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.get("/api/scan/results")

    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "completed"
    assert data["stage"] == "dev"
    assert "findings" in data
    assert "scanner_results" in data
    assert data["score"] == 100
    assert data["score_grade"] == "A"


@pytest.mark.asyncio
async def test_get_finding_not_found() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result()
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.get("/api/scan/results/nonexistent-id")

    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# Mark findings                                                                #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_mark_finding_updates_status() -> None:
    app = create_app(_make_config())
    result = _make_scan_result()

    # Add a finding to mark
    finding = Finding(
        id="test-finding-id", fingerprint="fp1", scanner="data_leakage",
        severity=Severity.HIGH, title="Test", description="desc",
        evidence={}, screenshots=[], llm_prompt="prompt",
        remediation="fix", category="Data Leakage",
        page="http://localhost:3000/", timestamp="2024-01-01T00:00:00Z",
    )
    result.findings.append(finding)

    mock_runner = MagicMock()
    mock_runner.get_result.return_value = result
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.post("/api/scan/findings/mark", json={
            "findings": [{"finding_id": "test-finding-id", "status": "resolved", "note": None}]
        })

    assert r.status_code == 200
    assert r.json()["updated"] == 1
    assert result.findings[0].mark_status == "resolved"
    assert len(result.finding_marks) == 1
    assert result.finding_marks[0].status == "resolved"


# --------------------------------------------------------------------------- #
# Export (Phase 4 stub)                                                        #
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_export_report_no_results_returns_404() -> None:
    app = create_app(_make_config())
    async with await _client(app) as c:
        r = await c.get("/api/report/export")
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_export_report_scan_running_returns_409() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="running")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.get("/api/report/export")
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_export_report_cancelled_scan_returns_409() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="cancelled")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.get("/api/report/export")
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_export_report_returns_html() -> None:
    app = create_app(_make_config())
    mock_runner = MagicMock()
    mock_runner.get_result.return_value = _make_scan_result(status="completed")
    app.state.runner = mock_runner

    async with await _client(app) as c:
        r = await c.get("/api/report/export")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert b"<html" in r.content.lower()
    assert b"vibe iterator" in r.content.lower()
