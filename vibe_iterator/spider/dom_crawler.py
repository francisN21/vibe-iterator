# vibe_iterator/spider/dom_crawler.py
"""BFS DOM crawler — follows <a href> links within the same origin."""
from __future__ import annotations

import logging
import re
import time
from collections import deque
from typing import Any, Callable
from urllib.parse import urlparse

from selenium.common.exceptions import WebDriverException
from selenium.webdriver.common.by import By

logger = logging.getLogger(__name__)

_PAGE_LOAD_TIMEOUT = 15  # seconds
_SETTLE_DELAY = 0.3      # seconds after navigation to let async requests fire
_DOM_ROUTE_SCRIPT = r"""
const values = new Set();
const attrNames = [
  "href",
  "action",
  "data-href",
  "data-url",
  "data-route",
  "data-path",
  "to",
  "routerlink",
  "ng-reflect-router-link",
  "xlink:href",
  "onclick"
];
for (const el of document.querySelectorAll("*")) {
  for (const attr of attrNames) {
    const value = el.getAttribute && el.getAttribute(attr);
    if (value) values.add(value);
  }
  if (el.dataset) {
    for (const [key, value] of Object.entries(el.dataset)) {
      const lowered = key.toLowerCase();
      if (value && /(href|url|route|path|to|link)/.test(lowered)) {
        values.add(value);
      }
    }
  }
}
return Array.from(values).slice(0, 1000);
"""


def crawl_dom(
    session: Any,
    seeds: list[str],
    base_url: str,
    max_pages: int = 30,
    max_depth: int = 3,
    on_page: Callable[[str, int], None] | None = None,
) -> list[str]:
    """BFS DOM crawl following <a href> links within the same origin.

    Args:
        session:   BrowserSession with a .driver attribute.
        seeds:     Initial URL paths to visit (e.g. ["/", "/login"]).
        base_url:  Origin to restrict links to (e.g. "http://localhost:3000").
        max_pages: Stop after visiting this many unique pages.
        max_depth: Do not follow links discovered deeper than this level.
        on_page:   Optional callable(url, depth) called after each page visit.
                   Used by discover_runner to run js_extractor per page.

    Returns:
        Ordered list of visited paths (not full URLs).
    """
    base = base_url.rstrip("/")
    driver = session.driver
    driver.set_page_load_timeout(_PAGE_LOAD_TIMEOUT)

    visited: set[str] = set()
    ordered: list[str] = []
    queue: deque[tuple[str, int]] = deque()

    for seed in seeds:
        path = _to_path(seed, base)
        if path and path not in visited:
            visited.add(path)
            queue.append((path, 0))

    while queue and len(ordered) < max_pages:
        path, depth = queue.popleft()
        url = base + path

        try:
            driver.get(url)
            time.sleep(_SETTLE_DELAY)
        except WebDriverException as exc:
            logger.debug("dom_crawler: failed to navigate to %s: %s", url, exc)
            continue

        ordered.append(path)

        if on_page is not None:
            try:
                on_page(url, depth)
            except Exception:
                pass

        if depth >= max_depth:
            continue

        try:
            for link_path in extract_candidate_paths(driver, base):
                if link_path and link_path not in visited:
                    visited.add(link_path)
                    queue.append((link_path, depth + 1))
        except Exception as exc:
            logger.debug("dom_crawler: link extraction failed on %s: %s", url, exc)

    return ordered


def _to_path(href: str, base: str) -> str | None:
    """Convert an href to a same-origin path, or None if external/non-navigable."""
    href = href.strip()
    if any(href.startswith(s) for s in ("mailto:", "tel:", "javascript:", "data:", "#")):
        return None
    try:
        parsed_base = urlparse(base)
        parsed = urlparse(href)
        if not parsed.netloc:
            # Relative path — strip query and fragment
            path = parsed.path.split("?")[0].split("#")[0]
            if not path:
                return "/"
            if not path.startswith("/"):
                if not _looks_like_relative_route(path):
                    return None
                path = "/" + path
            return path
        if parsed.netloc != parsed_base.netloc:
            return None
        path = parsed.path.split("?")[0].split("#")[0]
        return path or "/"
    except Exception:
        return None


def extract_candidate_paths(driver: Any, base: str) -> list[str]:
    """Extract same-origin route candidates from anchors, forms, and SPA hints."""
    candidates: list[str] = []
    for by, selector, attrs in (
        (By.TAG_NAME, "a", ("href",)),
        (By.TAG_NAME, "form", ("action",)),
        (
            By.CSS_SELECTOR,
            "[data-href], [data-url], [data-route], [to], [onclick]",
            ("data-href", "data-url", "data-route", "to", "onclick"),
        ),
    ):
        try:
            elements = driver.find_elements(by, selector)
        except Exception:
            continue
        for el in elements:
            for attr in attrs:
                raw = _safe_attr(el, attr)
                for value in _route_values(raw):
                    path = _to_path(value, base)
                    if path:
                        candidates.append(path)
    for raw in _browser_dom_route_values(driver):
        for value in _route_values(raw):
            path = _to_path(value, base)
            if path:
                candidates.append(path)
    return list(dict.fromkeys(candidates))


def _extract_candidate_paths(driver: Any, base: str) -> list[str]:
    """Backward-compatible alias for older tests/imports."""
    return extract_candidate_paths(driver, base)


def _browser_dom_route_values(driver: Any) -> list[str]:
    """Ask the browser for route-like attributes across the live DOM."""
    try:
        values = driver.execute_script(_DOM_ROUTE_SCRIPT)
    except Exception:
        return []
    if not isinstance(values, (list, tuple, set)):
        return []
    return [str(value) for value in values if value is not None]


def _route_values(raw: str | None) -> list[str]:
    if not raw:
        return []
    value = raw.strip()
    if not value:
        return []
    values = [value] if _looks_like_route_value(value) else []
    if "/" in value and not value.startswith(("/", "http://", "https://")):
        values.extend(match.group(1) for match in re.finditer(r"""['"]([^'"]*/[^'"]*)['"]""", value))
    return list(dict.fromkeys(values))


def _looks_like_route_value(value: str) -> bool:
    if value.startswith(("/", "http://", "https://")):
        return True
    return _looks_like_relative_route(value)


def _looks_like_relative_route(path: str) -> bool:
    if not path or path.startswith(("#", "//")):
        return False
    if any(char in path for char in ("'", '"', "(", ")", "<", ">", "{", "}", "\\")):
        return False
    if ":" in path or path.lower().startswith(("mailto", "tel", "javascript", "data")):
        return False
    return True


def _safe_attr(el: Any, attr: str) -> str | None:
    try:
        return el.get_attribute(attr)
    except Exception:
        return None
