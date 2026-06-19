"""Static dashboard contracts that keep frontend controls aligned with config."""

from pathlib import Path

STATIC_DIR = Path("vibe_iterator/server/static")


def test_home_stage_picker_exposes_firebase_stage() -> None:
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert "key: 'firebase'" in app_js


def test_home_stage_picker_exposes_safe_live_stage() -> None:
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert "key: 'safe-live'" in app_js
    assert "label: 'SAFE LIVE'" in app_js
    assert "tag: 'Smoke-safe'" in app_js


def test_firebase_panel_visibility_uses_configured_stage_not_stack_detection_only() -> None:
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert "const hasFirebaseStage = !!(configMeta && configMeta.stages && configMeta.stages.firebase);" in app_js
    assert "panel.hidden = !hasFirebaseStage;" in app_js


def test_firebase_panel_redirect_preserves_stage_query() -> None:
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert "window.location.href = '/scan?stage=firebase';" in app_js


def test_dashboard_has_scan_timing_selector() -> None:
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert 'id="scan-timing-profile"' in index
    assert "scan_timing_profile" in app_js
    assert "trace_event" in app_js


def test_dashboard_has_abuse_rate_limit_selector() -> None:
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert 'id="abuse-rate-limit-mode"' in index
    for mode in ("auto", "off", "safe", "balanced", "aggressive"):
        assert f'<option value="{mode}"' in index

    assert app_js.count("abuse_rate_limit_mode: getAbuseRateLimitMode(),") == 3
    assert "updateAbuseRateLimitWarning" in app_js
    assert "getAbuseRateLimitMode() !== 'aggressive'" in app_js
    assert "Aggressive mode may create test accounts or send test form submissions" in index
    assert "Use it only on apps you own or have permission to test." in index


def test_dashboard_has_manual_page_override_controls() -> None:
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert 'id="add-pages-btn"' in index
    assert 'id="show-pages-btn"' in index
    assert 'id="crawl-pages-panel"' in index
    assert 'id="crawl-pages-list"' in index
    assert 'id="extra-pages-input"' in index
    assert 'id="extra-pages-panel"' in index
    assert "renderCrawlPagesList" in app_js
    assert "getExtraPages()" in app_js
    assert app_js.count("extra_pages: getExtraPages(),") == 3
    assert "normalizeExtraPageInput" in app_js
    assert "External URLs are ignored" in index


def test_results_page_has_trace_sections() -> None:
    results = (STATIC_DIR / "results.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert "passed-checks" in results
    assert "scan-trace" in results
    assert "api-intelligence-trace" in results
    assert "renderTraceSections" in app_js
