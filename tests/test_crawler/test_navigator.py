"""Focused tests for page crawl timing and progress events."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from vibe_iterator.config import ScanTimingConfig
from vibe_iterator.crawler import navigator


def test_crawl_pages_uses_scan_timing_waits(monkeypatch) -> None:
    driver = MagicMock()
    session = SimpleNamespace(driver=driver)
    config = SimpleNamespace(
        target="http://localhost:3000",
        pages=["/", "/dashboard"],
        scan_timing=ScanTimingConfig(
            page_load_wait_seconds=0.11,
            capture_network_idle_seconds=0.22,
            between_pages_seconds=0.33,
        ),
    )
    network_listener = MagicMock()
    waits: list[float] = []
    events: list[dict] = []

    pages = [
        navigator.PageMetadata(
            url="http://localhost:3000/",
            status_code=200,
            title="Home",
            load_time_ms=10.0,
        ),
        navigator.PageMetadata(
            url="http://localhost:3000/dashboard",
            status_code=200,
            title="Dashboard",
            load_time_ms=12.0,
        ),
    ]

    def fake_visit(_driver, url, *, network_listener=None):
        assert network_listener is not None
        return pages[0] if url.endswith("/") else pages[1]

    monkeypatch.setattr(navigator, "_visit", fake_visit)
    monkeypatch.setattr(navigator.time, "sleep", waits.append)
    monkeypatch.setattr(
        navigator,
        "_drain_performance_log",
        lambda _driver: [{"message": "late"}],
    )

    result = navigator.crawl_pages(
        session,
        config,
        network_listener=network_listener,
        on_progress=events.append,
    )

    assert result == pages
    assert waits == [0.11, 0.22, 0.33, 0.11, 0.22]
    assert [event["type"] for event in events] == [
        "page_crawl_started",
        "page_crawl_waiting",
        "page_crawl_waiting",
        "page_crawl_completed",
        "page_crawl_waiting",
        "page_crawl_started",
        "page_crawl_waiting",
        "page_crawl_waiting",
        "page_crawl_completed",
    ]
    assert events[1]["data"] == {
        "url": "http://localhost:3000/",
        "seconds": 0.11,
        "reason": "page_load",
    }
    assert events[2]["data"] == {
        "url": "http://localhost:3000/",
        "seconds": 0.22,
        "reason": "capture_network_idle",
    }
    assert events[4]["data"] == {
        "url": "http://localhost:3000/",
        "seconds": 0.33,
        "reason": "between_pages",
    }
    network_listener.process_raw_logs.assert_any_call([{"message": "late"}])


def test_crawl_pages_uses_default_scan_timing_for_magicmock_config(monkeypatch) -> None:
    driver = MagicMock()
    session = SimpleNamespace(driver=driver)
    config = MagicMock()
    config.target = "http://localhost:3000"
    config.pages = ["/"]
    network_listener = MagicMock()
    waits: list[float] = []

    monkeypatch.setattr(
        navigator,
        "_visit",
        lambda _driver, url, *, network_listener=None: navigator.PageMetadata(
            url=url,
            status_code=200,
            title="Home",
            load_time_ms=10.0,
        ),
    )
    monkeypatch.setattr(navigator.time, "sleep", waits.append)
    monkeypatch.setattr(navigator, "_drain_performance_log", lambda _driver: [])

    navigator.crawl_pages(session, config, network_listener=network_listener)

    assert waits == [
        ScanTimingConfig().page_load_wait_seconds,
        ScanTimingConfig().capture_network_idle_seconds,
    ]
