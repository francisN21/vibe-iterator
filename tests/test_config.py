"""Tests for configuration loading, stage profiles, and priority resolution."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from vibe_iterator.config import (
    _DEFAULT_STAGES,
    _VALID_SCANNER_NAMES,
    ConfigError,
    load_config,
)
from vibe_iterator.discovery_memory import DISCOVERY_MEMORY_NAME, target_pair_key

# --------------------------------------------------------------------------- #
# Priority resolution                                                          #
# --------------------------------------------------------------------------- #

def test_target_priority_cli_then_env_then_yaml(monkeypatch) -> None:
    """Target resolution should match CONFIG.md: CLI > env > YAML."""
    yaml_path = Path("tests/.tmp-vibe-iterator.config.yaml")
    env_path = Path("tests/.tmp-missing.env")
    yaml_path.write_text("target: http://yaml.example\n", encoding="utf-8")

    try:
        monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "test@example.com")
        monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "password")
        monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://env.example")

        env_wins = load_config(yaml_path=yaml_path, env_path=env_path)
        cli_wins = load_config(
            target_override="http://cli.example",
            yaml_path=yaml_path,
            env_path=env_path,
        )

        assert env_wins.target == "http://env.example"
        assert cli_wins.target == "http://cli.example"
    finally:
        yaml_path.unlink(missing_ok=True)


def test_port_override(monkeypatch) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")
    cfg = load_config(port_override=9999)
    assert cfg.port == 9999


def test_missing_required_fields_raises(monkeypatch, tmp_path) -> None:
    from vibe_iterator.config import ConfigError
    monkeypatch.delenv("VIBE_ITERATOR_TEST_EMAIL", raising=False)
    monkeypatch.delenv("VIBE_ITERATOR_TEST_PASSWORD", raising=False)
    monkeypatch.delenv("VIBE_ITERATOR_TARGET", raising=False)
    env_path = tmp_path / "empty.env"
    env_path.write_text("", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(env_path=env_path)


# --------------------------------------------------------------------------- #
# Stage profiles                                                               #
# --------------------------------------------------------------------------- #

def test_dev_stage_has_correct_scanners() -> None:
    expected = {"data_leakage", "auth_check", "client_tampering", "firebase_auth"}
    assert set(_DEFAULT_STAGES["dev"]) == expected


def test_pre_deploy_includes_supabase_scanners() -> None:
    pre = set(_DEFAULT_STAGES["pre-deploy"])
    assert "rls_bypass" in pre
    assert "tier_escalation" in pre
    assert "bucket_limits" in pre
    assert "sql_injection" in pre
    assert "xss_check" in pre
    assert "api_exposure" in pre


def test_post_deploy_includes_cors() -> None:
    assert "cors_check" in _DEFAULT_STAGES["post-deploy"]


def test_all_stage_contains_every_valid_scanner() -> None:
    all_scanners = set(_DEFAULT_STAGES["all"])
    assert "firebase_auth" in all_scanners
    assert all_scanners == _VALID_SCANNER_NAMES


def test_firebase_stage_contains_firebase_scanners_only() -> None:
    assert _DEFAULT_STAGES["firebase"] == [
        "firebase_firestore",
        "firebase_rtdb",
        "firebase_storage",
        "firebase_auth",
        "firebase_functions",
    ]


def test_safe_live_stage_contains_only_reduced_risk_smoke_scanners() -> None:
    assert _DEFAULT_STAGES["safe-live"] == [
        "data_leakage",
        "api_key_exposure",
        "cors_check",
        "info_disclosure",
        "open_redirect_check",
        "websocket_check",
    ]


def test_safe_live_stage_excludes_active_or_cross_user_scanners() -> None:
    safe_live = set(_DEFAULT_STAGES["safe-live"])

    excluded = {
        "auth_check",
        "api_exposure",
        "rls_bypass",
        "idor_check",
        "rate_limit_check",
        "path_traversal_check",
        "ssrf_check",
        "graphql_check",
        "csrf_check",
        "webhook_check",
        "unsafe_payload_check",
        "file_upload_check",
    }
    assert safe_live.isdisjoint(excluded)


def test_valid_scanner_names_include_all_default_stage_scanners() -> None:
    stage_scanners = {
        scanner
        for scanner_list in _DEFAULT_STAGES.values()
        for scanner in scanner_list
    }
    assert stage_scanners == _VALID_SCANNER_NAMES


def test_dev_is_subset_of_pre_deploy() -> None:
    dev = set(_DEFAULT_STAGES["dev"])
    pre = set(_DEFAULT_STAGES["pre-deploy"])
    assert dev.issubset(pre)


def test_scanners_for_stage_returns_list(monkeypatch) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")
    cfg = load_config()
    assert isinstance(cfg.scanners_for_stage("dev"), list)
    assert len(cfg.scanners_for_stage("dev")) > 0
    assert cfg.scanners_for_stage("nonexistent") == []


# --------------------------------------------------------------------------- #
# YAML config override                                                         #
# --------------------------------------------------------------------------- #

def test_yaml_stage_override(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        "stages:\n  dev:\n    scanners: [data_leakage, auth_check]\n",
        encoding="utf-8",
    )
    cfg = load_config(yaml_path=yaml_file)
    assert cfg.stages["dev"] == ["data_leakage", "auth_check"]


def test_yaml_stage_override_accepts_firebase_scanners(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        "stages:\n  firebase:\n    scanners: [firebase_auth, firebase_storage]\n",
        encoding="utf-8",
    )
    cfg = load_config(yaml_path=yaml_file)
    assert cfg.stages["firebase"] == ["firebase_auth", "firebase_storage"]


def test_yaml_invalid_scanner_raises(monkeypatch, tmp_path) -> None:
    from vibe_iterator.config import ConfigError
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        "stages:\n  dev:\n    scanners: [not_a_real_scanner]\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Unknown scanner"):
        load_config(yaml_path=yaml_file)


# --------------------------------------------------------------------------- #
# Stack config                                                                 #
# --------------------------------------------------------------------------- #

def test_stack_from_yaml(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        "stack:\n  backend: supabase\n  auth: supabase-auth\n  storage: supabase\n",
        encoding="utf-8",
    )
    cfg = load_config(yaml_path=yaml_file)
    assert cfg.stack.backend == "supabase"
    assert cfg.stack.detection_source == "manually-configured"


def test_scanner_timeout_from_yaml(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scanner_timeout_seconds: 12\n", encoding="utf-8")
    cfg = load_config(yaml_path=yaml_file)
    assert cfg.scanner_timeout_seconds == 12


def test_invalid_scanner_timeout_raises(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scanner_timeout_seconds: 0\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="scanner_timeout_seconds"):
        load_config(yaml_path=yaml_file)


# --------------------------------------------------------------------------- #
# Scan timing config                                                           #
# --------------------------------------------------------------------------- #

def test_scan_timing_defaults_to_balanced(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("", encoding="utf-8")

    cfg = load_config(yaml_path=yaml_file)

    assert cfg.scan_timing.profile == "balanced"
    assert cfg.scan_timing.page_load_wait_seconds == 3.0
    assert cfg.scan_timing.between_pages_seconds == 1.0
    assert cfg.scan_timing.between_scanners_seconds == 1.0
    assert cfg.scan_timing.between_active_probes_ms == 500
    assert cfg.scan_timing.request_timeout_seconds == 8.0
    assert cfg.scan_timing.capture_network_idle_seconds == 2.0


def test_scan_timing_thorough_profile(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scan_timing:\n  profile: thorough\n", encoding="utf-8")

    cfg = load_config(yaml_path=yaml_file)

    assert cfg.scan_timing.profile == "thorough"
    assert cfg.scan_timing.page_load_wait_seconds == 5.0
    assert cfg.scan_timing.between_pages_seconds == 2.0
    assert cfg.scan_timing.between_scanners_seconds == 2.0
    assert cfg.scan_timing.between_active_probes_ms == 750
    assert cfg.scan_timing.request_timeout_seconds == 10.0
    assert cfg.scan_timing.capture_network_idle_seconds == 3.0


def test_scan_timing_custom_values(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        """
scan_timing:
  profile: custom
  page_load_wait_seconds: 1.5
  between_pages_seconds: 0.5
  between_scanners_seconds: 0.75
  between_active_probes_ms: 250
  request_timeout_seconds: 6.5
  capture_network_idle_seconds: 1.25
""",
        encoding="utf-8",
    )

    cfg = load_config(yaml_path=yaml_file)

    assert cfg.scan_timing.profile == "custom"
    assert cfg.scan_timing.page_load_wait_seconds == 1.5
    assert cfg.scan_timing.between_pages_seconds == 0.5
    assert cfg.scan_timing.between_scanners_seconds == 0.75
    assert cfg.scan_timing.between_active_probes_ms == 250
    assert cfg.scan_timing.request_timeout_seconds == 6.5
    assert cfg.scan_timing.capture_network_idle_seconds == 1.25


def test_scan_timing_rejects_invalid_profile(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scan_timing:\n  profile: turbo\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="scan_timing.profile"):
        load_config(yaml_path=yaml_file)


def test_scan_timing_rejects_non_mapping(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")

    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("scan_timing: []\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="scan_timing"):
        load_config(yaml_path=yaml_file)


def test_second_account_configured_true(monkeypatch) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL_2", "t2@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD_2", "pw2")
    cfg = load_config()
    assert cfg.second_account_configured is True


def test_second_account_configured_false_when_partial(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "t@e.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_TARGET", "http://localhost:3000")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL_2", "t2@e.com")
    monkeypatch.delenv("VIBE_ITERATOR_TEST_PASSWORD_2", raising=False)
    env_path = tmp_path / "empty.env"
    env_path.write_text("", encoding="utf-8")
    import warnings
    with warnings.catch_warnings(record=True):
        cfg = load_config(env_path=env_path)
    assert cfg.second_account_configured is False


# --------------------------------------------------------------------------- #
# Rate limit scanner config                                                     #
# --------------------------------------------------------------------------- #

def test_rate_limit_deep_scan_defaults_false(tmp_path):
    """rate_limit_deep_scan defaults to False when not in YAML."""
    env = tmp_path / ".env"
    env.write_text("VIBE_ITERATOR_TEST_EMAIL=t@e.com\nVIBE_ITERATOR_TEST_PASSWORD=pw\nVIBE_ITERATOR_TARGET=http://localhost:3000\n")
    cfg = load_config(env_path=str(env))
    assert cfg.rate_limit_deep_scan is False


def test_rate_limit_deep_scan_loaded_from_yaml(tmp_path):
    """rate_limit_deep_scan is read from YAML."""
    env = tmp_path / ".env"
    env.write_text("VIBE_ITERATOR_TEST_EMAIL=t@e.com\nVIBE_ITERATOR_TEST_PASSWORD=pw\nVIBE_ITERATOR_TARGET=http://localhost:3000\n")
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("rate_limit_deep_scan: true\n", encoding="utf-8")
    cfg = load_config(env_path=str(env), yaml_path=str(yaml_file))
    assert cfg.rate_limit_deep_scan is True


def test_rate_limit_check_in_pre_deploy_stage(tmp_path):
    """rate_limit_check scanner appears in pre-deploy stage."""
    env = tmp_path / ".env"
    env.write_text("VIBE_ITERATOR_TEST_EMAIL=t@e.com\nVIBE_ITERATOR_TEST_PASSWORD=pw\nVIBE_ITERATOR_TARGET=http://localhost:3000\n")
    cfg = load_config(env_path=str(env))
    assert "rate_limit_check" in cfg.scanners_for_stage("pre-deploy")


def test_rate_limit_check_not_in_dev_stage(tmp_path):
    """rate_limit_check scanner is NOT in the dev stage (too slow)."""
    env = tmp_path / ".env"
    env.write_text("VIBE_ITERATOR_TEST_EMAIL=t@e.com\nVIBE_ITERATOR_TEST_PASSWORD=pw\nVIBE_ITERATOR_TARGET=http://localhost:3000\n")
    cfg = load_config(env_path=str(env))
    assert "rate_limit_check" not in cfg.scanners_for_stage("dev")


def test_abuse_rate_limit_check_stage_membership_after_registration(tmp_path):
    """abuse_rate_limit_check is registered only in higher-coverage stage profiles."""
    env = tmp_path / ".env"
    env.write_text("VIBE_ITERATOR_TEST_EMAIL=t@e.com\nVIBE_ITERATOR_TEST_PASSWORD=pw\nVIBE_ITERATOR_TARGET=http://localhost:3000\n")
    cfg = load_config(env_path=str(env))

    assert "abuse_rate_limit_check" not in cfg.scanners_for_stage("dev")
    assert "abuse_rate_limit_check" not in cfg.scanners_for_stage("safe-live")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("pre-deploy")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("post-deploy")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("all")


def test_abuse_rate_limit_defaults_public_target_safe(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=t@e.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=pw\n"
        "VIBE_ITERATOR_TARGET=https://example.com\n",
        encoding="utf-8",
    )

    cfg = load_config(env_path=str(env))

    assert cfg.abuse_rate_limit.mode == "auto"
    assert cfg.abuse_rate_limit.resolved_mode("https://example.com") == "safe"
    assert cfg.abuse_rate_limit.max_attempts_for_target("https://example.com") == 2


def test_abuse_rate_limit_defaults_local_target_balanced(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=t@e.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=pw\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )

    cfg = load_config(env_path=str(env))

    assert cfg.abuse_rate_limit.resolved_mode("http://localhost:3000") == "balanced"
    assert cfg.abuse_rate_limit.max_attempts_for_target("http://localhost:3000") == 5


def test_abuse_rate_limit_loaded_from_yaml(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=t@e.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=pw\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text(
        """
abuse_rate_limit:
  mode: aggressive
  max_attempts_safe: 3
  max_attempts_balanced: 6
  max_attempts_aggressive: 11
  probe_email_domain: example.test
  include_contact_forms: false
  include_signup: true
  include_password_reset: false
  include_magic_link: true
  include_verification_resend: false
  verify_post_signup_access: false
""",
        encoding="utf-8",
    )

    cfg = load_config(env_path=str(env), yaml_path=str(yaml_file))

    assert cfg.abuse_rate_limit.mode == "aggressive"
    assert cfg.abuse_rate_limit.max_attempts_for_target("http://localhost:3000") == 11
    assert cfg.abuse_rate_limit.probe_email_domain == "example.test"
    assert cfg.abuse_rate_limit.include_contact_forms is False
    assert cfg.abuse_rate_limit.include_signup is True
    assert cfg.abuse_rate_limit.include_password_reset is False
    assert cfg.abuse_rate_limit.include_magic_link is True
    assert cfg.abuse_rate_limit.include_verification_resend is False
    assert cfg.abuse_rate_limit.verify_post_signup_access is False


def test_abuse_rate_limit_rejects_invalid_mode(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=t@e.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=pw\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    yaml_file = tmp_path / "vibe-iterator.config.yaml"
    yaml_file.write_text("abuse_rate_limit:\n  mode: reckless\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="abuse_rate_limit.mode"):
        load_config(env_path=str(env), yaml_path=str(yaml_file))


# --------------------------------------------------------------------------- #
# API intelligence config                                                       #
# --------------------------------------------------------------------------- #

def test_api_intelligence_defaults(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text("target: http://localhost:3000\npages: ['/']\n", encoding="utf-8")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    cfg = load_config(yaml_path=cfg_path, env_path=tmp_path / ".missing.env")
    assert cfg.api_intelligence.mode == "auto"
    assert cfg.api_intelligence.max_route_candidates == 200


def test_discovery_memory_merges_only_matching_target_pair(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text("target: https://determinext.com\npages: ['/']\n", encoding="utf-8")
    matching_key = target_pair_key("https://determinext.com", "https://api.determinext.com")
    other_key = target_pair_key(
        "https://sharkyspestcontrolbayarea.com",
        "https://api.sharkyspestcontrolbayarea.com",
    )
    (tmp_path / DISCOVERY_MEMORY_NAME).write_text(
        json.dumps(
            {
                "version": 1,
                "targets": {
                    matching_key: {
                        "frontend_url": "https://determinext.com",
                        "backend_url": "https://api.determinext.com",
                        "pages": ["/billing", "/admin"],
                        "api_endpoints": [],
                    },
                    other_key: {
                        "frontend_url": "https://sharkyspestcontrolbayarea.com",
                        "backend_url": "https://api.sharkyspestcontrolbayarea.com",
                        "pages": ["/pest-control", "/termite"],
                        "api_endpoints": [],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("VIBE_ITERATOR_TARGET", raising=False)
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_BACKEND_URL", "https://api.determinext.com")

    cfg = load_config(yaml_path=cfg_path, env_path=tmp_path / ".missing.env")

    assert "/billing" in cfg.pages
    assert "/admin" in cfg.pages
    assert "/pest-control" not in cfg.pages
    assert "/termite" not in cfg.pages


def test_unscoped_legacy_sidecar_is_ignored_by_config(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text("target: https://determinext.com\npages: ['/']\n", encoding="utf-8")
    (tmp_path / "vibe-iterator.discovered.yaml").write_text(
        yaml.safe_dump({"pages": ["/stale-from-other-app"]}),
        encoding="utf-8",
    )
    monkeypatch.delenv("VIBE_ITERATOR_TARGET", raising=False)
    monkeypatch.delenv("VIBE_ITERATOR_BACKEND_URL", raising=False)
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")

    cfg = load_config(yaml_path=cfg_path, env_path=tmp_path / ".missing.env")

    assert "/stale-from-other-app" not in cfg.pages


def test_matching_legacy_sidecar_is_still_merged(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text("target: https://determinext.com\npages: ['/']\n", encoding="utf-8")
    (tmp_path / "vibe-iterator.discovered.yaml").write_text(
        yaml.safe_dump(
            {
                "target": "https://determinext.com",
                "backend_url": "https://api.determinext.com",
                "pages": ["/legacy-match"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("VIBE_ITERATOR_TARGET", raising=False)
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    monkeypatch.setenv("VIBE_ITERATOR_BACKEND_URL", "https://api.determinext.com")

    cfg = load_config(yaml_path=cfg_path, env_path=tmp_path / ".missing.env")

    assert "/legacy-match" in cfg.pages


def test_api_intelligence_yaml_overrides(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text(
        """
target: http://localhost:3000
pages: ['/']
api_intelligence:
  mode: safe
  max_route_candidates: 25
  max_methods_per_route: 4
  max_hidden_params_per_endpoint: 7
  request_timeout_seconds: 2
  total_timeout_seconds: 11
  wordlists:
    routes: builtin
    params: builtin
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    cfg = load_config(yaml_path=cfg_path)
    assert cfg.api_intelligence.mode == "safe"
    assert cfg.api_intelligence.max_route_candidates == 25
    assert cfg.api_intelligence.max_methods_per_route == 4
    assert cfg.api_intelligence.max_hidden_params_per_endpoint == 7
    assert cfg.api_intelligence.request_timeout_seconds == 2
    assert cfg.api_intelligence.total_timeout_seconds == 11


def test_api_intelligence_non_dict_uses_defaults(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text(
        """
target: http://localhost:3000
pages: ['/']
api_intelligence: bad
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    cfg = load_config(yaml_path=cfg_path)
    assert cfg.api_intelligence.mode == "auto"
    assert cfg.api_intelligence.max_route_candidates == 200


def test_api_intelligence_non_dict_wordlists_uses_builtin_defaults(tmp_path, monkeypatch):
    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text(
        """
target: http://localhost:3000
pages: ['/']
api_intelligence:
  wordlists: bad
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    cfg = load_config(yaml_path=cfg_path)
    assert cfg.api_intelligence.route_wordlist == "builtin"
    assert cfg.api_intelligence.param_wordlist == "builtin"


def test_api_intelligence_null_numeric_raises_config_error(tmp_path, monkeypatch):
    from vibe_iterator.config import ConfigError

    cfg_path = tmp_path / "vibe-iterator.config.yaml"
    cfg_path.write_text(
        """
target: http://localhost:3000
pages: ['/']
api_intelligence:
  max_route_candidates:
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("VIBE_ITERATOR_TEST_EMAIL", "a@example.com")
    monkeypatch.setenv("VIBE_ITERATOR_TEST_PASSWORD", "pw")
    with pytest.raises(ConfigError, match="api_intelligence"):
        load_config(yaml_path=cfg_path)
