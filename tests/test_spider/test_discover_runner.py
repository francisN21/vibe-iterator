# tests/test_spider/test_discover_runner.py
"""Tests for discover_runner.py — mocks all spider components, no browser."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from vibe_iterator.api_inventory import ApiEndpoint, ApiIntelligenceConfig, ApiInventory
from vibe_iterator.discovery_memory import DISCOVERY_MEMORY_NAME, target_pair_key
from vibe_iterator.engine.discover_runner import (
    DiscoveryResult,
    _write_sidecar,
    load_sidecar,
    run_discovery,
)


def _cfg(max_pages: int = 30, max_depth: int = 3) -> MagicMock:
    c = MagicMock()
    c.target = "http://localhost:3000"
    c.pages = ["/", "/login"]
    c.spider_max_pages = max_pages
    c.spider_max_depth = max_depth
    c.api_intelligence = ApiIntelligenceConfig(mode="safe")
    c.backend_url = None
    return c


def _run(cfg, tmp_path: Path, sitemap=None, dom=None, js=None, api=None):
    session = MagicMock()
    network = MagicMock()
    network.get_requests.return_value = []
    with patch("vibe_iterator.engine.discover_runner.fetch_sitemap_routes",
               return_value=sitemap or []), \
         patch("vibe_iterator.engine.discover_runner.crawl_dom",
               return_value=dom or []), \
         patch("vibe_iterator.engine.discover_runner.extract_js_routes",
               return_value=js or []), \
         patch("vibe_iterator.engine.discover_runner.harvest_endpoints",
               return_value=api or []):
        return run_discovery(cfg, session, network, yaml_dir=tmp_path)


def test_sidecar_written():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _run(_cfg(), tmp_path, sitemap=["/about"], dom=["/contact"], api=["GET /api/users"])
        assert (tmp_path / "vibe-iterator.discovered.yaml").exists()


def test_discovery_memory_written_by_target_pair():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cfg = _cfg()
        cfg.target = "https://example-saas.test"
        cfg.backend_url = "https://api.example-saas.test"

        _run(cfg, tmp_path, sitemap=["/about"], dom=["/dashboard"], api=["GET /api/users"])

        memory_path = tmp_path / DISCOVERY_MEMORY_NAME
        assert memory_path.exists()
        memory = json.loads(memory_path.read_text(encoding="utf-8"))
        key = target_pair_key("https://example-saas.test", "https://api.example-saas.test")
        assert key in memory["targets"]
        assert memory["targets"][key]["pages"] == ["/about", "/dashboard"]
        assert memory["targets"][key]["api_endpoints"] == ["GET /api/users"]


def test_sidecar_includes_target_pair_metadata():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cfg = _cfg()
        cfg.target = "https://example-saas.test"
        cfg.backend_url = "https://api.example-saas.test"

        _run(cfg, tmp_path, sitemap=["/about"])

        data = (tmp_path / "vibe-iterator.discovered.yaml").read_text(encoding="utf-8")
        assert "target: https://example-saas.test" in data
        assert "backend_url: https://api.example-saas.test" in data


def test_pages_merged_and_sorted():
    with tempfile.TemporaryDirectory() as tmp:
        result = _run(_cfg(), Path(tmp), sitemap=["/about"], dom=["/contact"])
        assert "/about" in result.pages
        assert "/contact" in result.pages
        assert result.pages == sorted(result.pages)


def test_js_routes_are_recrawled_before_persisting():
    cfg = _cfg(max_pages=5, max_depth=3)
    session = MagicMock()
    network = MagicMock()
    network.get_requests.return_value = []
    captured_crawls: list[dict] = []

    def _mock_crawl_dom(sess, seeds, **kwargs):
        captured_crawls.append({"seeds": list(seeds), "max_pages": kwargs["max_pages"]})
        if len(captured_crawls) == 1:
            kwargs["on_page"]("http://localhost:3000/", 0)
            return ["/"]
        return ["/settings", "/settings/profile"]

    with tempfile.TemporaryDirectory() as tmp:
        with patch("vibe_iterator.engine.discover_runner.fetch_sitemap_routes",
                   return_value=[]), \
             patch("vibe_iterator.engine.discover_runner.crawl_dom",
                   side_effect=_mock_crawl_dom), \
             patch("vibe_iterator.engine.discover_runner.extract_js_routes",
                   return_value=["/settings"]), \
             patch("vibe_iterator.engine.discover_runner.harvest_endpoints",
                   return_value=[]):
            result = run_discovery(cfg, session, network, yaml_dir=Path(tmp))

    assert len(captured_crawls) == 2
    assert captured_crawls[1]["seeds"] == ["/settings"]
    assert captured_crawls[1]["max_pages"] == 4
    assert "/settings/profile" in result.pages


def test_api_endpoints_returned():
    with tempfile.TemporaryDirectory() as tmp:
        result = _run(_cfg(), Path(tmp), api=["GET /api/users", "POST /api/auth/login"])
        assert "GET /api/users" in result.api_endpoints


def test_sidecar_written_when_empty():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _run(_cfg(), tmp_path)
        assert (tmp_path / "vibe-iterator.discovered.yaml").exists()


def test_load_sidecar_round_trip():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _run(_cfg(), tmp_path, sitemap=["/a"], api=["GET /api/x"])
        loaded = load_sidecar(tmp_path)
        assert loaded is not None
        assert "/a" in loaded.pages
        assert "GET /api/x" in loaded.api_endpoints


def test_sidecar_round_trips_api_inventory():
    inventory = ApiInventory(
        generated_at="2026-01-01T00:00:00Z",
        mode="auto",
        resolved_mode="aggressive",
        target="http://localhost:3000",
        endpoints=[
            ApiEndpoint(
                method="POST",
                url="http://localhost:3000/api/projects",
                origin="http://localhost:3000",
                path="/api/projects",
                normalized_path="/api/projects",
                status_codes=[201],
                request_content_types=["application/json"],
                auth_observed=True,
                sources=["network:http://localhost:3000/api/projects"],
                risk_tags=["state_changing"],
            ),
        ],
        summary={"endpoints": 1, "state_changing": 1},
        warnings=["Aggressive API intelligence may send additional probing requests."],
    )
    result = DiscoveryResult(
        pages=["/projects"],
        api_endpoints=["POST /api/projects"],
        discovered_at="2026-01-01T00:00:00Z",
        api_inventory=inventory,
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _write_sidecar(result, tmp_path / "vibe-iterator.discovered.yaml")
        loaded = load_sidecar(tmp_path)

    assert loaded is not None
    assert loaded.api_inventory == inventory


def test_load_sidecar_absent_returns_none():
    with tempfile.TemporaryDirectory() as tmp:
        assert load_sidecar(Path(tmp)) is None


def test_root_always_in_crawl_seeds():
    """'/' must be seeded even when sitemap and config.pages are both empty."""
    cfg = MagicMock()
    cfg.target = "http://localhost:3000"
    cfg.pages = []  # user configured nothing
    cfg.spider_max_pages = 30
    cfg.spider_max_depth = 3
    cfg.api_intelligence = ApiIntelligenceConfig(mode="safe")

    session = MagicMock()
    network = MagicMock()
    network.get_requests.return_value = []

    captured_seeds: list[list[str]] = []

    def _mock_crawl_dom(sess, seeds, **kwargs):
        captured_seeds.append(list(seeds))
        return ["/"]

    with tempfile.TemporaryDirectory() as tmp:
        with patch("vibe_iterator.engine.discover_runner.fetch_sitemap_routes",
                   return_value=[]), \
             patch("vibe_iterator.engine.discover_runner.crawl_dom",
                   side_effect=_mock_crawl_dom), \
             patch("vibe_iterator.engine.discover_runner.extract_js_routes",
                   return_value=[]), \
             patch("vibe_iterator.engine.discover_runner.harvest_endpoints",
                   return_value=[]):
            run_discovery(cfg, session, network, yaml_dir=Path(tmp))

    assert captured_seeds, "crawl_dom was not called"
    assert "/" in captured_seeds[0], f"'/' missing from seeds: {captured_seeds[0]}"
