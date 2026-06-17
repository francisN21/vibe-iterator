"""Integration tests for API inventory wiring in normal scans."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from vibe_iterator.api_inventory import ApiIntelligenceConfig, ApiInventory
from vibe_iterator.engine.runner import ScanRunner
from vibe_iterator.listeners.network import NetworkRequest


def _make_config() -> MagicMock:
    cfg = MagicMock()
    cfg.target = "http://localhost:3000"
    cfg.test_email = "test@example.com"
    cfg.test_password = "password"
    cfg.second_account_configured = False
    cfg.stack = SimpleNamespace(backend="supabase", detection_source="manually-configured")
    cfg.pages = ["/", "/dashboard"]
    cfg.scanner_timeout_seconds = 10
    cfg.scanners_for_stage.return_value = ["api_exposure"]
    cfg.api_intelligence = ApiIntelligenceConfig(mode="safe")
    return cfg


@pytest.mark.asyncio
async def test_normal_scan_injects_api_inventory_into_scanner_and_result() -> None:
    cfg = _make_config()
    runner = ScanRunner(cfg, on_event=lambda event: None, scan_id="inventory-test")

    scanner = MagicMock()
    scanner.name = "api_exposure"
    scanner.category = "API Exposure"
    scanner.requires_stack = ["any"]
    scanner.requires_second_account = False
    scanner.run.return_value = []

    network = MagicMock()
    network.get_requests.return_value = [
        NetworkRequest(
            request_id="request-1",
            method="POST",
            url="http://localhost:3000/api/projects/123?include=owner",
            headers={"Content-Type": "application/json", "Authorization": "Bearer test"},
            post_data='{"role":"admin"}',
            timestamp=1.0,
            status_code=201,
            response_headers={"Content-Type": "application/json"},
        )
    ]
    network.summary.return_value = {"total": 1, "GET": 0, "POST": 1, "PUT": 0, "DELETE": 0, "PATCH": 0}

    pages = [
        SimpleNamespace(url="http://localhost:3000/", status_code=200),
        SimpleNamespace(url="http://localhost:3000/dashboard", status_code=200),
    ]

    with patch("vibe_iterator.engine.runner._load_scanner", return_value=scanner), \
            patch("vibe_iterator.engine.runner.browser_mod.launch", return_value=MagicMock()), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=pages), \
            patch("vibe_iterator.engine.runner.NetworkListener", return_value=network), \
            patch("vibe_iterator.listeners.console.ConsoleListener"), \
            patch("vibe_iterator.listeners.storage.StorageListener"):
        result = await runner.run("dev")

    _, listeners, _ = scanner.run.call_args.args
    api_inventory = listeners["api_inventory"]

    assert isinstance(api_inventory, ApiInventory)
    assert api_inventory.endpoints[0].method == "POST"
    assert api_inventory.endpoints[0].normalized_path == "/api/projects/{id}"
    assert result.discovered_surface is not None
    assert result.discovered_surface.api_inventory is api_inventory
    assert any(event["scanner"] == "api_intelligence" for event in result.trace_events)
    assert result.trace_summary["passed"] >= 1


@pytest.mark.asyncio
async def test_api_inventory_trace_survives_when_no_scanner_runs() -> None:
    cfg = _make_config()
    cfg.scanners_for_stage.return_value = ["missing_scanner"]
    runner = ScanRunner(cfg, on_event=lambda event: None, scan_id="inventory-no-scanner-test")

    network = MagicMock()
    network.get_requests.return_value = [
        NetworkRequest(
            request_id="request-1",
            method="GET",
            url="http://localhost:3000/api/projects",
            headers={},
            post_data=None,
            timestamp=1.0,
            status_code=200,
            response_headers={"Content-Type": "application/json"},
        )
    ]
    network.summary.return_value = {"total": 1, "GET": 1, "POST": 0, "PUT": 0, "DELETE": 0, "PATCH": 0}

    pages = [SimpleNamespace(url="http://localhost:3000/", status_code=200)]

    with patch("vibe_iterator.engine.runner._load_scanner", side_effect=ImportError("missing")), \
            patch("vibe_iterator.engine.runner.browser_mod.launch", return_value=MagicMock()), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=pages), \
            patch("vibe_iterator.engine.runner.NetworkListener", return_value=network), \
            patch("vibe_iterator.listeners.console.ConsoleListener"), \
            patch("vibe_iterator.listeners.storage.StorageListener"):
        result = await runner.run("dev")

    assert result.status == "completed"
    assert result.scanner_results == []
    assert any(event["scanner"] == "api_intelligence" for event in result.trace_events)
    assert result.trace_summary["passed"] >= 1


@pytest.mark.asyncio
async def test_normal_scan_persists_current_target_discovery_surface(tmp_path: Path) -> None:
    cfg = _make_config()
    cfg.target = "https://sharkyspestcontrolbayarea.com"
    cfg.backend_url = "https://api.sharkyspestcontrolbayarea.com"
    cfg.results_dir = tmp_path / "vibe-iterator-results"
    runner = ScanRunner(cfg, on_event=lambda event: None, scan_id="inventory-persist-test")

    scanner = MagicMock()
    scanner.name = "api_exposure"
    scanner.category = "API Exposure"
    scanner.requires_stack = ["any"]
    scanner.requires_second_account = False
    scanner.run.return_value = []

    network = MagicMock()
    network.get_requests.return_value = [
        NetworkRequest(
            request_id="request-1",
            method="POST",
            url="https://api.sharkyspestcontrolbayarea.com/api/contact",
            headers={"Content-Type": "application/json"},
            post_data='{"email":"a@example.com"}',
            timestamp=1.0,
            status_code=202,
            response_headers={"Content-Type": "application/json"},
        )
    ]
    network.summary.return_value = {"total": 1, "GET": 0, "POST": 1, "PUT": 0, "DELETE": 0, "PATCH": 0}

    pages = [
        SimpleNamespace(url="https://sharkyspestcontrolbayarea.com/", status_code=200),
        SimpleNamespace(url="https://sharkyspestcontrolbayarea.com/signup", status_code=200),
    ]

    with patch("vibe_iterator.engine.runner._load_scanner", return_value=scanner), \
            patch("vibe_iterator.engine.runner.browser_mod.launch", return_value=MagicMock()), \
            patch("vibe_iterator.crawler.auth.login"), \
            patch("vibe_iterator.crawler.navigator.crawl_pages", return_value=pages), \
            patch("vibe_iterator.engine.runner.NetworkListener", return_value=network), \
            patch("vibe_iterator.listeners.console.ConsoleListener"), \
            patch("vibe_iterator.listeners.storage.StorageListener"):
        result = await runner.run("dev")

    assert result.status == "completed"
    sidecar = yaml.safe_load((tmp_path / "vibe-iterator.discovered.yaml").read_text(encoding="utf-8"))
    assert sidecar["frontend_url"] == "https://sharkyspestcontrolbayarea.com"
    assert sidecar["backend_url"] == "https://api.sharkyspestcontrolbayarea.com"
    assert sidecar["pages"] == ["/", "/signup"]
    assert sidecar["api_endpoints"] == ["POST /api/contact"]
