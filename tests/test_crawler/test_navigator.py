"""Focused tests for page crawl timing and progress events."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from selenium.common.exceptions import WebDriverException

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


def test_crawl_pages_discovers_same_origin_dom_routes_during_scan(monkeypatch) -> None:
    driver = MagicMock()
    session = SimpleNamespace(driver=driver)
    config = SimpleNamespace(
        target="http://localhost:3000",
        pages=["/"],
        spider_max_pages=5,
        spider_max_depth=2,
        scan_timing=ScanTimingConfig(
            page_load_wait_seconds=0,
            capture_network_idle_seconds=0,
            between_pages_seconds=0,
        ),
    )
    visited_urls: list[str] = []
    events: list[dict] = []

    def fake_visit(_driver, url, *, network_listener=None):
        visited_urls.append(url)
        return navigator.PageMetadata(
            url=url,
            status_code=200,
            title=url.rsplit("/", 1)[-1],
            load_time_ms=10.0,
        )

    def fake_extract(_driver, _base):
        if visited_urls == ["http://localhost:3000/"]:
            return ["/signup"]
        return []

    monkeypatch.setattr(navigator, "_visit", fake_visit)
    monkeypatch.setattr(navigator, "extract_candidate_paths", fake_extract, raising=False)
    monkeypatch.setattr(navigator.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(navigator, "_drain_performance_log", lambda _driver: [])

    result = navigator.crawl_pages(session, config, on_progress=events.append)

    assert [page.url for page in result] == [
        "http://localhost:3000/",
        "http://localhost:3000/signup",
    ]
    assert any(
        event["type"] == "page_discovered"
        and event["data"]["url"] == "http://localhost:3000/signup"
        and event["data"]["source"] == "dom"
        for event in events
    )


def test_format_navigation_error_removes_selenium_stacktrace_noise() -> None:
    error = navigator._format_navigation_error(
        WebDriverException(
            "timeout: Timed out receiving message from renderer: 19.733\n"
            "  (Session info: chrome=148.0.7778.217)\n"
            "Stacktrace:\n"
            "        chromedriver!GetHandleVerifier [0x123]"
        )
    )

    assert error == (
        "timeout: Timed out receiving message from renderer: 19.733 "
        "(Session info: chrome=148.0.7778.217)"
    )
