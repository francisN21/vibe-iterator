# tests/test_spider/test_dom_crawler.py
"""Tests for dom_crawler.py — mocks Selenium driver, no real browser."""
from __future__ import annotations

from unittest.mock import MagicMock

from vibe_iterator.spider.dom_crawler import _to_path, crawl_dom


def _mock_session(pages: dict[str, list[str]]) -> MagicMock:
    """Build a mock BrowserSession where each page URL maps to hrefs returned.

    pages = {"http://localhost:3000/": ["http://localhost:3000/about"], ...}
    """
    visited_urls: list[str] = []

    def _get(url: str) -> None:
        visited_urls.append(url)

    def _find_elements(by, tag):
        if not visited_urls:
            return []
        last_url = visited_urls[-1]
        hrefs = pages.get(last_url, [])
        elements = []
        for href in hrefs:
            el = MagicMock()
            el.get_attribute.return_value = href
            elements.append(el)
        return elements

    driver = MagicMock()
    driver.get.side_effect = _get
    driver.find_elements.side_effect = _find_elements

    session = MagicMock()
    session.driver = driver
    return session


def _mock_rich_session(pages: dict[str, dict[str, list[str]]]) -> MagicMock:
    """Build a mock BrowserSession with anchors, forms, and SPA route attributes."""
    visited_urls: list[str] = []

    def _get(url: str) -> None:
        visited_urls.append(url)

    def _find_elements(by, selector):
        if not visited_urls:
            return []
        last_url = visited_urls[-1]
        page = pages.get(last_url, {})
        attrs = []
        if selector == "a":
            attrs = [("href", value) for value in page.get("anchors", [])]
        elif selector == "form":
            attrs = [("action", value) for value in page.get("forms", [])]
        elif selector == "[data-href], [data-url], [data-route], [to], [onclick]":
            attrs = [("data-href", value) for value in page.get("route_attrs", [])]
            attrs.extend(("onclick", value) for value in page.get("onclick", []))

        elements = []
        for attr_name, attr_value in attrs:
            el = MagicMock()
            el.get_attribute.side_effect = lambda name, attr_name=attr_name, attr_value=attr_value: (
                attr_value if name == attr_name else None
            )
            elements.append(el)
        return elements

    driver = MagicMock()
    driver.get.side_effect = _get
    driver.find_elements.side_effect = _find_elements

    session = MagicMock()
    session.driver = driver
    return session


BASE = "http://localhost:3000"


def test_crawl_visits_seed():
    session = _mock_session({f"{BASE}/": []})
    result = crawl_dom(session, ["/"], BASE)
    assert "/" in result


def test_crawl_follows_links():
    session = _mock_session({
        f"{BASE}/": [f"{BASE}/about", f"{BASE}/contact"],
        f"{BASE}/about": [],
        f"{BASE}/contact": [],
    })
    result = crawl_dom(session, ["/"], BASE, max_pages=10)
    assert "/about" in result
    assert "/contact" in result


def test_crawl_follows_forms_and_spa_route_attributes():
    session = _mock_rich_session({
        f"{BASE}/": {
            "anchors": [],
            "forms": [f"{BASE}/contact"],
            "route_attrs": ["/settings"],
        },
        f"{BASE}/contact": {},
        f"{BASE}/settings": {},
    })
    result = crawl_dom(session, ["/"], BASE, max_pages=10)
    assert "/contact" in result
    assert "/settings" in result


def test_crawl_extracts_routes_from_spa_onclick_handlers():
    session = _mock_rich_session({
        f"{BASE}/": {
            "onclick": ["router.push('/billing')"],
        },
        f"{BASE}/billing": {},
    })
    result = crawl_dom(session, ["/"], BASE, max_pages=10)
    assert "/billing" in result
    assert "router.push('/billing')" not in result


def test_crawl_extracts_routes_from_browser_dom_snapshot():
    session = _mock_session({
        f"{BASE}/": [],
        f"{BASE}/signup": [],
    })
    session.driver.execute_script.return_value = [
        "/signup",
        "/pricing?utm=nav#top",
        "https://example.com/outside",
    ]

    result = crawl_dom(session, ["/"], BASE, max_pages=10)

    assert "/signup" in result
    assert "/pricing" in result
    assert not any("example.com" in path for path in result)


def test_max_pages_respected():
    pages = {f"{BASE}/": [f"{BASE}/p{i}" for i in range(10)]}
    for i in range(10):
        pages[f"{BASE}/p{i}"] = []
    session = _mock_session(pages)
    result = crawl_dom(session, ["/"], BASE, max_pages=3)
    assert len(result) <= 3


def test_external_links_not_followed():
    session = _mock_session({
        f"{BASE}/": ["https://example.com/page", f"{BASE}/local"],
        f"{BASE}/local": [],
    })
    result = crawl_dom(session, ["/"], BASE)
    assert "/local" in result
    assert not any("example.com" in p for p in result)


def test_mailto_skipped():
    assert _to_path("mailto:foo@bar.com", BASE) is None


def test_javascript_href_skipped():
    assert _to_path("javascript:void(0)", BASE) is None


def test_same_origin_absolute_href():
    assert _to_path(f"{BASE}/about", BASE) == "/about"


def test_relative_href():
    assert _to_path("/about", BASE) == "/about"


def test_relative_href_without_leading_slash_is_normalized():
    assert _to_path("about", BASE) == "/about"


def test_javascript_route_snippet_is_not_treated_as_path():
    assert _to_path("router.push('/billing')", BASE) is None


def test_depth_limit_prevents_deep_follow():
    # Depth=0 → visit seed, follow links to depth 1 only, stop before depth 2
    session = _mock_session({
        f"{BASE}/": [f"{BASE}/level1"],
        f"{BASE}/level1": [f"{BASE}/level2"],
        f"{BASE}/level2": [f"{BASE}/level3"],
        f"{BASE}/level3": [],
    })
    result = crawl_dom(session, ["/"], BASE, max_pages=10, max_depth=1)
    assert "/" in result
    assert "/level1" in result
    assert "/level2" not in result
