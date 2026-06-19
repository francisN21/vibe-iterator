"""Page crawler — visits configured URLs and captures page metadata."""

from __future__ import annotations

import json
import logging
import time
from collections import deque
from dataclasses import dataclass
from numbers import Real
from typing import TYPE_CHECKING, Any

from selenium.common.exceptions import WebDriverException

from vibe_iterator.config import Config, ScanTimingConfig
from vibe_iterator.crawler.browser import BrowserSession
from vibe_iterator.spider.dom_crawler import extract_candidate_paths

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

_PAGE_LOAD_TIMEOUT = 20  # seconds


@dataclass
class PageMetadata:
    """Result of visiting a single page."""

    url: str
    status_code: int        # HTTP status — 0 if unknown/navigation failed
    title: str
    load_time_ms: float
    error: str | None = None


def crawl_pages(
    session: BrowserSession,
    config: Config,
    *,
    on_page: object | None = None,
    network_listener: Any | None = None,
    on_progress: object | None = None,
) -> list[PageMetadata]:
    """Visit each page in config.pages and return metadata for each.

    Args:
        session:          Active, authenticated BrowserSession.
        config:           Loaded Config with target URL and pages list.
        on_page:          Optional callable(PageMetadata) — called after each page visit.
                          Used by the engine to emit page_navigated events.
        network_listener: Optional NetworkListener — when provided, the performance log
                          is drained once per page and shared with the listener so both
                          status-code extraction and network capture see all events.
        on_progress:      Optional callable(dict) — receives page crawl progress events.

    Returns:
        Ordered list of PageMetadata, one per configured page.
    """
    results: list[PageMetadata] = []
    driver = session.driver
    driver.set_page_load_timeout(_PAGE_LOAD_TIMEOUT)
    timing = _scan_timing(config)

    max_pages = _safe_positive_int(getattr(config, "spider_max_pages", None), len(config.pages))
    max_depth = _safe_non_negative_int(getattr(config, "spider_max_depth", None), 0)
    queued: deque[tuple[str, int]] = deque()
    seen_paths: set[str] = set()
    for path in config.pages:
        normalized = _normalize_path(path)
        if normalized not in seen_paths:
            seen_paths.add(normalized)
            queued.append((normalized, 0))

    while queued and len(results) < max_pages:
        path, depth = queued.popleft()
        url = _build_url(config.target, path)
        _emit_progress(on_progress, "page_crawl_started", {"url": url})
        meta = _visit(driver, url, network_listener=network_listener)
        results.append(meta)

        if on_page is not None:
            try:
                on_page(meta)
            except Exception:
                pass  # event callback errors never crash the crawler

        _wait(
            timing["page_load_wait_seconds"],
            url=url,
            reason="page_load",
            on_progress=on_progress,
        )
        _wait(
            timing["capture_network_idle_seconds"],
            url=url,
            reason="capture_network_idle",
            on_progress=on_progress,
        )
        raw_logs = _drain_performance_log(driver)
        if network_listener is not None:
            try:
                network_listener.process_raw_logs(raw_logs)
            except Exception:
                pass
        _emit_progress(
            on_progress,
            "page_crawl_completed",
            {
                "url": meta.url,
                "status_code": meta.status_code,
                "title": meta.title,
                "load_time_ms": meta.load_time_ms,
                "error": meta.error,
            },
        )
        if depth < max_depth and len(seen_paths) < max_pages:
            for discovered_path in _discover_dom_paths(driver, config.target):
                if len(seen_paths) >= max_pages:
                    break
                normalized_discovered = _normalize_path(discovered_path)
                if normalized_discovered in seen_paths:
                    continue
                seen_paths.add(normalized_discovered)
                queued.append((normalized_discovered, depth + 1))
                _emit_progress(
                    on_progress,
                    "page_discovered",
                    {
                        "url": _build_url(config.target, normalized_discovered),
                        "path": normalized_discovered,
                        "source": "dom",
                        "depth": depth + 1,
                    },
                )
        if queued:
            _wait(
                timing["between_pages_seconds"],
                url=url,
                reason="between_pages",
                on_progress=on_progress,
            )

    return results


def _visit(driver: object, url: str, *, network_listener: Any | None = None) -> PageMetadata:
    """Navigate to a URL, capture status code and page title."""
    from selenium.webdriver.remote.webdriver import WebDriver
    assert isinstance(driver, WebDriver)

    start = time.monotonic()
    status_code = 0
    error = None

    try:
        driver.get(url)
        # Drain the performance log once. If a NetworkListener is attached, feed it
        # the same raw entries so both status-code extraction and request capture see
        # every CDP event — avoids double-draining the ring buffer.
        raw_logs = _drain_performance_log(driver)
        if network_listener is not None:
            try:
                network_listener.process_raw_logs(raw_logs)
            except Exception:
                pass
        status_code = _extract_status_from_raw_logs(raw_logs) or 200
    except WebDriverException as exc:
        error = _format_navigation_error(exc)
        logger.warning("Failed to navigate to %s: %s", url, error)

    load_time_ms = (time.monotonic() - start) * 1000
    title = ""
    try:
        title = driver.title or ""
    except Exception:
        pass

    logger.info("Navigated to %s [%d] in %.0fms", url, status_code, load_time_ms)
    return PageMetadata(
        url=url,
        status_code=status_code,
        title=title,
        load_time_ms=load_time_ms,
        error=error,
    )


def _format_navigation_error(exc: WebDriverException) -> str:
    """Return the useful part of a Selenium navigation error."""
    message = getattr(exc, "msg", None) or str(exc)
    message = str(message).split("Stacktrace:", 1)[0]
    message = message.replace("Message:", "", 1).strip()
    lines = [line.strip() for line in message.splitlines() if line.strip()]
    compact = " ".join(lines)
    return compact[:240]


def _build_url(target: str, path: str) -> str:
    """Combine target base URL with a path, avoiding double slashes."""
    target = target.rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    return target + path


def _normalize_path(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return "/"
    if not text.startswith("/"):
        text = "/" + text
    return text


def _discover_dom_paths(driver: object, target: str) -> list[str]:
    try:
        return extract_candidate_paths(driver, target)
    except Exception:
        return []


def _drain_performance_log(driver: object) -> list:
    """Fetch and return all pending Chrome performance log entries."""
    try:
        from selenium.webdriver.remote.webdriver import WebDriver
        assert isinstance(driver, WebDriver)
        return driver.get_log("performance")
    except Exception:
        return []


def _extract_status_from_raw_logs(raw_logs: list) -> int | None:
    """Return the HTTP status code of the most recent Document response in raw_logs."""
    for entry in reversed(raw_logs):
        try:
            msg = json.loads(entry.get("message", "{}")).get("message", {})
        except (json.JSONDecodeError, AttributeError):
            continue
        if msg.get("method") == "Network.responseReceived":
            params = msg.get("params", {})
            if params.get("type") == "Document":
                return params.get("response", {}).get("status")
    return None


def _emit_progress(on_progress: object | None, event_type: str, data: dict[str, Any]) -> None:
    """Emit a progress event without letting callback failures affect crawling."""
    if on_progress is None:
        return
    try:
        on_progress({"type": event_type, "data": data})
    except Exception:
        pass


def _wait(seconds: float, *, url: str, reason: str, on_progress: object | None) -> None:
    _emit_progress(
        on_progress,
        "page_crawl_waiting",
        {"url": url, "seconds": seconds, "reason": reason},
    )
    time.sleep(seconds)


def _scan_timing(config: Config) -> dict[str, float]:
    defaults = ScanTimingConfig()
    scan_timing = getattr(config, "scan_timing", None)
    return {
        "page_load_wait_seconds": _safe_seconds(
            getattr(scan_timing, "page_load_wait_seconds", None),
            defaults.page_load_wait_seconds,
        ),
        "capture_network_idle_seconds": _safe_seconds(
            getattr(scan_timing, "capture_network_idle_seconds", None),
            defaults.capture_network_idle_seconds,
        ),
        "between_pages_seconds": _safe_seconds(
            getattr(scan_timing, "between_pages_seconds", None),
            defaults.between_pages_seconds,
        ),
    }


def _safe_seconds(value: Any, fallback: float) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        return fallback
    seconds = float(value)
    if seconds < 0:
        return fallback
    return seconds


def _safe_positive_int(value: Any, fallback: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return max(1, fallback)
    return max(1, value)


def _safe_non_negative_int(value: Any, fallback: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return max(0, fallback)
    return max(0, value)
