"""Load, validate, and expose the merged configuration from .env and YAML."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlparse

import yaml
from dotenv import load_dotenv

from vibe_iterator.api_inventory import ApiIntelligenceConfig
from vibe_iterator.discovery_memory import (
    load_discovery_memory_entry,
    load_matching_legacy_sidecar,
)

# Default stage → scanner mapping (mirrors vibe-iterator.config.yaml)
_FIREBASE_SCANNERS: list[str] = [
    "firebase_firestore",
    "firebase_rtdb",
    "firebase_storage",
    "firebase_auth",
    "firebase_functions",
]

_SAFE_LIVE_SCANNERS: list[str] = [
    "data_leakage",
    "api_key_exposure",
    "cors_check",
    "info_disclosure",
    "open_redirect_check",
    "websocket_check",
]

_DEFAULT_STAGES: dict[str, list[str]] = {
    "dev": ["data_leakage", "auth_check", "client_tampering", "firebase_auth"],
    "safe-live": list(_SAFE_LIVE_SCANNERS),
    "pre-deploy": [
        "data_leakage", "auth_check", "client_tampering",
        "rls_bypass", "tier_escalation", "bucket_limits",
        "sql_injection", "xss_check", "api_exposure",
        "mass_assignment", "info_disclosure", "idor_check",
        "http_method_tampering", "rate_limit_check", "abuse_rate_limit_check", "open_redirect_check",
        "path_traversal_check", "ssrf_check", "csrf_check", "graphql_check", "webhook_check",
        "websocket_check", "unsafe_payload_check", "file_upload_check",
        *_FIREBASE_SCANNERS,
    ],
    "post-deploy": [
        "cors_check", "data_leakage", "auth_check",
        "api_exposure", "api_key_exposure", "bucket_limits",
        "sql_injection", "mass_assignment", "info_disclosure",
        "idor_check", "http_method_tampering", "rate_limit_check", "abuse_rate_limit_check",
        *_FIREBASE_SCANNERS,
    ],
    "all": [
        "data_leakage", "rls_bypass", "tier_escalation", "bucket_limits",
        "auth_check", "client_tampering", "sql_injection",
        "cors_check", "xss_check", "api_exposure", "api_key_exposure",
        "mass_assignment", "info_disclosure", "idor_check",
        "http_method_tampering", "rate_limit_check", "abuse_rate_limit_check", "open_redirect_check",
        "path_traversal_check", "ssrf_check", "csrf_check", "graphql_check", "webhook_check",
        "websocket_check", "unsafe_payload_check", "file_upload_check",
        *_FIREBASE_SCANNERS,
    ],
    "firebase": list(_FIREBASE_SCANNERS),
}

_DEFAULT_PAGES: list[str] = ["/", "/login", "/dashboard", "/profile"]

_VALID_SCANNER_NAMES: frozenset[str] = frozenset(
    scanner
    for scanner_list in _DEFAULT_STAGES.values()
    for scanner in scanner_list
)


@dataclass
class StackConfig:
    """Technology stack settings."""

    backend: str = "custom"        # supabase | firebase | custom
    auth: str = "custom"           # supabase-auth | firebase-auth | custom
    storage: str = "custom"        # supabase | firebase | s3 | custom
    detection_source: str = "auto-detect"  # auto-detect | manually-configured


@dataclass
class ScanTimingConfig:
    """Waits, delays, and request timeouts used while scanning."""

    profile: str = "balanced"
    page_load_wait_seconds: float = 3.0
    between_pages_seconds: float = 1.0
    between_scanners_seconds: float = 1.0
    between_active_probes_ms: int = 500
    request_timeout_seconds: float = 8.0
    capture_network_idle_seconds: float = 2.0


_ABUSE_RATE_LIMIT_MODES = {"auto", "off", "safe", "balanced", "aggressive"}


@dataclass
class AbuseRateLimitConfig:
    """Controls rotating-email abuse workflow probes."""

    mode: str = "auto"
    max_attempts_safe: int = 2
    max_attempts_balanced: int = 5
    max_attempts_aggressive: int = 10
    probe_email_domain: str = "vibe-iterator-test.invalid"
    include_contact_forms: bool = True
    include_signup: bool = True
    include_password_reset: bool = True
    include_magic_link: bool = True
    include_verification_resend: bool = True
    verify_post_signup_access: bool = True

    def resolved_mode(self, target: str) -> str:
        if self.mode != "auto":
            return self.mode
        return "balanced" if _is_local_or_private_target(target) else "safe"

    def max_attempts_for_target(self, target: str) -> int:
        mode = self.resolved_mode(target)
        if mode == "off":
            return 0
        if mode == "safe":
            return self.max_attempts_safe
        if mode == "balanced":
            return self.max_attempts_balanced
        return self.max_attempts_aggressive


_SCAN_TIMING_PROFILES: dict[str, ScanTimingConfig] = {
    "fast": ScanTimingConfig(
        profile="fast",
        page_load_wait_seconds=1.0,
        between_pages_seconds=0.25,
        between_scanners_seconds=0.25,
        between_active_probes_ms=100,
        request_timeout_seconds=5.0,
        capture_network_idle_seconds=0.5,
    ),
    "balanced": ScanTimingConfig(),
    "thorough": ScanTimingConfig(
        profile="thorough",
        page_load_wait_seconds=5.0,
        between_pages_seconds=2.0,
        between_scanners_seconds=2.0,
        between_active_probes_ms=750,
        request_timeout_seconds=10.0,
        capture_network_idle_seconds=3.0,
    ),
}


@dataclass
class Config:
    """Merged runtime configuration. Passed to engine and all scanners."""

    # Target
    target: str

    # Auth
    test_email: str
    test_password: str
    test_email_2: str | None
    test_password_2: str | None

    # Supabase specifics (optional)
    supabase_url: str | None
    supabase_anon_key: str | None

    # Scan scope
    pages: list[str]
    stages: dict[str, list[str]]

    # Stack
    stack: StackConfig

    # Server
    port: int

    # Limits
    scanner_timeout_seconds: int = 60
    scan_timing: ScanTimingConfig = field(default_factory=ScanTimingConfig)

    # Spider (endpoint discovery)
    spider_max_pages: int = 30
    spider_max_depth: int = 3

    # Rate limit scanner
    rate_limit_deep_scan: bool = False

    # Abuse workflow probes
    abuse_rate_limit: AbuseRateLimitConfig = field(default_factory=AbuseRateLimitConfig)

    # API intelligence scanner foundation
    api_intelligence: ApiIntelligenceConfig = field(default_factory=ApiIntelligenceConfig)

    # Optional separate backend API URL (when frontend and backend run on different ports)
    backend_url: str | None = None

    # History
    results_dir: Path = field(default_factory=lambda: Path.cwd() / "vibe-iterator-results")

    @property
    def second_account_configured(self) -> bool:
        """True when both second-account credentials are present."""
        return bool(self.test_email_2 and self.test_password_2)

    def scanners_for_stage(self, stage: str) -> list[str]:
        """Return the ordered scanner list for a stage."""
        return self.stages.get(stage, [])


class ConfigError(Exception):
    """Raised when required configuration is missing or invalid."""


def _load_scan_timing_config(yaml_data: dict) -> ScanTimingConfig:
    """Build scan timing config from an optional YAML mapping."""
    raw = yaml_data.get("scan_timing", {})
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError("scan_timing must be a mapping.")

    profile = str(raw.get("profile", "balanced")).strip().lower()
    if profile not in {*_SCAN_TIMING_PROFILES, "custom"}:
        raise ConfigError(
            "scan_timing.profile must be one of: fast, balanced, thorough, custom."
        )

    base = _SCAN_TIMING_PROFILES["balanced" if profile == "custom" else profile]
    explicit_values = {
        "page_load_wait_seconds": float,
        "between_pages_seconds": float,
        "between_scanners_seconds": float,
        "between_active_probes_ms": int,
        "request_timeout_seconds": float,
        "capture_network_idle_seconds": float,
    }

    values: dict[str, str | float | int] = {"profile": profile}
    for key, converter in explicit_values.items():
        if key not in raw:
            continue
        try:
            values[key] = converter(raw[key])
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"scan_timing.{key} must be numeric.") from exc

    scan_timing = replace(base, **values)
    _validate_scan_timing_config(scan_timing)
    return scan_timing


def _load_abuse_rate_limit_config(yaml_data: dict) -> AbuseRateLimitConfig:
    raw = yaml_data.get("abuse_rate_limit", {})
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError("abuse_rate_limit must be a mapping.")

    values: dict[str, object] = {}
    if "mode" in raw:
        values["mode"] = str(raw["mode"]).strip().lower()

    int_fields = {
        "max_attempts_safe",
        "max_attempts_balanced",
        "max_attempts_aggressive",
    }
    for key in int_fields:
        if key in raw:
            try:
                values[key] = int(raw[key])
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"abuse_rate_limit.{key} must be an integer.") from exc

    bool_fields = {
        "include_contact_forms",
        "include_signup",
        "include_password_reset",
        "include_magic_link",
        "include_verification_resend",
        "verify_post_signup_access",
    }
    for key in bool_fields:
        if key in raw:
            if not isinstance(raw[key], bool):
                raise ConfigError(f"abuse_rate_limit.{key} must be true or false.")
            values[key] = raw[key]

    if "probe_email_domain" in raw:
        values["probe_email_domain"] = str(raw["probe_email_domain"]).strip()

    config = AbuseRateLimitConfig(**values)
    _validate_abuse_rate_limit_config(config)
    return config


def _validate_abuse_rate_limit_config(config: AbuseRateLimitConfig) -> None:
    if config.mode not in _ABUSE_RATE_LIMIT_MODES:
        raise ConfigError(
            "abuse_rate_limit.mode must be one of: auto, off, safe, balanced, aggressive."
        )
    for key in ("max_attempts_safe", "max_attempts_balanced", "max_attempts_aggressive"):
        value = getattr(config, key)
        if value < 0:
            raise ConfigError(f"abuse_rate_limit.{key} must be nonnegative.")
    if not config.probe_email_domain or "@" in config.probe_email_domain:
        raise ConfigError("abuse_rate_limit.probe_email_domain must be a domain name.")


def _validate_scan_timing_config(scan_timing: ScanTimingConfig) -> None:
    nonnegative_values = {
        "page_load_wait_seconds": scan_timing.page_load_wait_seconds,
        "between_pages_seconds": scan_timing.between_pages_seconds,
        "between_scanners_seconds": scan_timing.between_scanners_seconds,
        "between_active_probes_ms": scan_timing.between_active_probes_ms,
        "capture_network_idle_seconds": scan_timing.capture_network_idle_seconds,
    }
    for field_name, value in nonnegative_values.items():
        if value < 0:
            raise ConfigError(f"scan_timing.{field_name} must be nonnegative.")
    if scan_timing.request_timeout_seconds <= 0:
        raise ConfigError("scan_timing.request_timeout_seconds must be greater than 0.")


def _is_local_or_private_target(target: str) -> bool:
    host = (urlparse(target).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def load_config(
    *,
    target_override: str | None = None,
    port_override: int | None = None,
    yaml_path: str | Path | None = None,
    env_path: str | Path | None = None,
) -> Config:
    """Load config from .env and optional YAML, applying CLI overrides last.

    Priority (highest → lowest):
      1. CLI overrides (target_override, port_override)
      2. .env / environment variables
      3. vibe-iterator.config.yaml
      4. Built-in defaults
    """
    # Load .env (silently skipped if file not found — env vars may already be set)
    load_dotenv(env_path or Path.cwd() / ".env", override=False)

    # ------------------------------------------------------------------ #
    # Parse YAML (optional)                                               #
    # ------------------------------------------------------------------ #
    yaml_data: dict = {}
    yaml_file = Path(yaml_path) if yaml_path else Path.cwd() / "vibe-iterator.config.yaml"
    if yaml_file.exists():
        with yaml_file.open() as fh:
            raw = yaml.safe_load(fh) or {}
        yaml_data = raw if isinstance(raw, dict) else {}

    # ------------------------------------------------------------------ #
    # Required fields                                                     #
    # ------------------------------------------------------------------ #
    test_email = os.getenv("VIBE_ITERATOR_TEST_EMAIL", "")
    test_password = os.getenv("VIBE_ITERATOR_TEST_PASSWORD", "")
    target_from_env = os.getenv("VIBE_ITERATOR_TARGET", "")
    target_from_yaml = str(yaml_data.get("target", "")).strip()

    # Resolve target: CLI > env > YAML
    target = (
        target_override
        or target_from_env
        or target_from_yaml
    ).rstrip("/")

    missing: list[str] = []
    if not test_email:
        missing.append("VIBE_ITERATOR_TEST_EMAIL")
    if not test_password:
        missing.append("VIBE_ITERATOR_TEST_PASSWORD")
    if not target:
        missing.append("VIBE_ITERATOR_TARGET (or --target flag)")
    if missing:
        raise ConfigError(
            "Missing required configuration:\n"
            + "\n".join(f"  • {m}" for m in missing)
            + "\n\nSet these in your .env file (see .env.example)."
        )

    # ------------------------------------------------------------------ #
    # Optional fields                                                     #
    # ------------------------------------------------------------------ #
    test_email_2 = os.getenv("VIBE_ITERATOR_TEST_EMAIL_2") or None
    test_password_2 = os.getenv("VIBE_ITERATOR_TEST_PASSWORD_2") or None

    # Warn if second account is partially configured
    if bool(test_email_2) != bool(test_password_2):
        import warnings
        warnings.warn(
            "Second test account partially configured — "
            "set both VIBE_ITERATOR_TEST_EMAIL_2 and VIBE_ITERATOR_TEST_PASSWORD_2 "
            "to enable cross-user checks.",
            stacklevel=2,
        )
        test_email_2 = None
        test_password_2 = None

    supabase_url = os.getenv("VIBE_ITERATOR_SUPABASE_URL") or None
    supabase_anon_key = os.getenv("VIBE_ITERATOR_SUPABASE_ANON_KEY") or None

    # ------------------------------------------------------------------ #
    # Port                                                                #
    # ------------------------------------------------------------------ #
    port_env = os.getenv("VIBE_ITERATOR_PORT")
    port = port_override or (int(port_env) if port_env else 3001)

    # ------------------------------------------------------------------ #
    # Limits                                                              #
    # ------------------------------------------------------------------ #
    scanner_timeout_raw = yaml_data.get("scanner_timeout_seconds", 60)
    try:
        scanner_timeout_seconds = int(scanner_timeout_raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError("scanner_timeout_seconds must be an integer.") from exc
    if scanner_timeout_seconds <= 0:
        raise ConfigError("scanner_timeout_seconds must be greater than 0.")
    scan_timing = _load_scan_timing_config(yaml_data)
    abuse_rate_limit = _load_abuse_rate_limit_config(yaml_data)

    # ------------------------------------------------------------------ #
    # Spider                                                               #
    # ------------------------------------------------------------------ #
    spider_raw = yaml_data.get("spider", {}) or {}
    try:
        spider_max_pages = int(spider_raw.get("max_pages", 30))
        spider_max_depth = int(spider_raw.get("max_depth", 3))
    except (TypeError, ValueError) as exc:
        raise ConfigError("spider.max_pages and spider.max_depth must be integers.") from exc
    if spider_max_pages < 1:
        raise ConfigError("spider.max_pages must be at least 1.")
    if spider_max_depth < 0:
        raise ConfigError("spider.max_depth must be 0 or greater.")

    # ------------------------------------------------------------------ #
    # Rate limit scanner                                                   #
    # ------------------------------------------------------------------ #
    rate_limit_deep_scan = bool(yaml_data.get("rate_limit_deep_scan", False))
    backend_url = (os.getenv("VIBE_ITERATOR_BACKEND_URL") or "").rstrip("/") or None

    # ------------------------------------------------------------------ #
    # API intelligence                                                     #
    # ------------------------------------------------------------------ #
    api_intelligence_raw = yaml_data.get("api_intelligence", {}) or {}
    if not isinstance(api_intelligence_raw, dict):
        api_intelligence_raw = {}
    wordlists_raw = api_intelligence_raw.get("wordlists", {}) or {}
    if not isinstance(wordlists_raw, dict):
        wordlists_raw = {}
    try:
        api_intelligence = ApiIntelligenceConfig(
            mode=api_intelligence_raw.get("mode", "auto"),
            max_route_candidates=int(api_intelligence_raw.get("max_route_candidates", 200)),
            max_methods_per_route=int(api_intelligence_raw.get("max_methods_per_route", 6)),
            max_hidden_params_per_endpoint=int(
                api_intelligence_raw.get("max_hidden_params_per_endpoint", 20)
            ),
            request_timeout_seconds=int(api_intelligence_raw.get("request_timeout_seconds", 3)),
            total_timeout_seconds=int(api_intelligence_raw.get("total_timeout_seconds", 45)),
            route_wordlist=wordlists_raw.get("routes", "builtin"),
            param_wordlist=wordlists_raw.get("params", "builtin"),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"api_intelligence configuration is invalid: {exc}") from exc

    # ------------------------------------------------------------------ #
    # Pages                                                               #
    # ------------------------------------------------------------------ #
    pages_raw = yaml_data.get("pages", _DEFAULT_PAGES)
    if not isinstance(pages_raw, list) or not pages_raw:
        import warnings
        warnings.warn(
            "No pages configured in vibe-iterator.config.yaml — using defaults.",
            stacklevel=2,
        )
        pages_raw = _DEFAULT_PAGES
    pages: list[str] = [str(p) for p in pages_raw]

    # Merge only discovery pages saved for this frontend/backend app pair.
    discovered_entry = load_discovery_memory_entry(yaml_file.parent, target, backend_url)
    if discovered_entry is None:
        discovered_entry = load_matching_legacy_sidecar(yaml_file.parent, target, backend_url)
    if discovered_entry is not None:
        _existing = set(pages)
        for _p in discovered_entry.pages:
            if _p not in _existing:
                pages.append(_p)
                _existing.add(_p)

    # ------------------------------------------------------------------ #
    # Stages                                                              #
    # ------------------------------------------------------------------ #
    stages_raw = yaml_data.get("stages", {})
    stages: dict[str, list[str]] = dict(_DEFAULT_STAGES)
    for stage_name, stage_cfg in stages_raw.items():
        if isinstance(stage_cfg, dict) and "scanners" in stage_cfg:
            scanner_list = stage_cfg["scanners"]
            invalid = [s for s in scanner_list if s not in _VALID_SCANNER_NAMES]
            if invalid:
                raise ConfigError(
                    f"Unknown scanner(s) in stage '{stage_name}': {invalid}\n"
                    f"Valid scanners: {sorted(_VALID_SCANNER_NAMES)}"
                )
            stages[stage_name] = scanner_list

    # ------------------------------------------------------------------ #
    # Stack                                                               #
    # ------------------------------------------------------------------ #
    stack_raw = yaml_data.get("stack", {})
    if stack_raw:
        stack = StackConfig(
            backend=stack_raw.get("backend", "custom"),
            auth=stack_raw.get("auth", "custom"),
            storage=stack_raw.get("storage", "custom"),
            detection_source="manually-configured",
        )
    else:
        stack = StackConfig()

    results_dir = yaml_file.parent / "vibe-iterator-results"

    return Config(
        target=target,
        test_email=test_email,
        test_password=test_password,
        test_email_2=test_email_2,
        test_password_2=test_password_2,
        supabase_url=supabase_url,
        supabase_anon_key=supabase_anon_key,
        pages=pages,
        stages=stages,
        stack=stack,
        port=port,
        scanner_timeout_seconds=scanner_timeout_seconds,
        scan_timing=scan_timing,
        spider_max_pages=spider_max_pages,
        spider_max_depth=spider_max_depth,
        rate_limit_deep_scan=rate_limit_deep_scan,
        abuse_rate_limit=abuse_rate_limit,
        api_intelligence=api_intelligence,
        backend_url=backend_url,
        results_dir=results_dir,
    )
