# Abuse Rate Limit Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `abuse_rate_limit_check`, a runtime scanner that proves whether signup, contact, reset, magic-link, OTP, and verification flows can be abused by changing email addresses across repeated attempts.

**Architecture:** Add a new scanner with its own config model, API Inventory abuse tags, dashboard mode control, trace evidence, and proof tests against the vulnerable fixture. Keep generic fixed-body brute-force behavior in `rate_limit_check`; this scanner owns workflow abuse with rotating emails and safe/balanced/aggressive controls.

**Tech Stack:** Python stdlib HTTP via `urllib.request`, existing `BaseScanner` and `TraceRecorder`, FastAPI route models, vanilla dashboard HTML/CSS/JS, pytest, ruff.

---

## File Structure

- Create `vibe_iterator/scanners/abuse_rate_limit_check.py`: scanner, endpoint discovery, rotating email payloads, classification, trace events, findings.
- Modify `vibe_iterator/config.py`: add `AbuseRateLimitConfig`, defaults, YAML parsing, validation, and default mode resolution for local vs public targets.
- Modify `vibe_iterator/api_inventory.py`: add abuse-oriented risk tags so discovered endpoints can feed the scanner.
- Modify `vibe_iterator/engine/runner.py`: register `abuse_rate_limit_check`.
- Modify `vibe_iterator/server/routes.py`: add scanner metadata, risk metadata, request override validation, and runtime mode override.
- Modify `vibe_iterator/server/static/index.html`: add the dashboard mode selector and warning text.
- Modify `vibe_iterator/server/static/js/app.js`: read the selector, toggle warning copy, and send `abuse_rate_limit_mode` to scan start requests.
- Modify `vibe_iterator/server/static/css/dashboard.css`: style the new control using the existing advanced panel style.
- Modify `tests/fixtures/vulnerable_app/app.py`: add vulnerable and hardened local endpoints for proof tests.
- Create `tests/test_scanners/test_abuse_rate_limit_check.py`: unit tests for config, discovery, payloads, classification, findings, and trace events.
- Create `tests/test_scanners/test_abuse_rate_limit_check_proof.py`: real HTTP tests against fixture app.
- Modify `tests/test_config.py`: config defaults, YAML loading, validation, and stage inclusion.
- Modify `tests/test_api_inventory.py`: abuse risk tag tests.
- Modify `tests/test_server/test_routes.py`: API override acceptance and invalid mode rejection.
- Modify `tests/test_server/test_frontend_static_contracts.py`: dashboard selector and request body contract.
- Modify docs: `README.md`, `docs/CONFIG.md`, `docs/SCANNERS.md`, `docs/SCANNER_COVERAGE.md`.

---

### Task 1: Config Model And Defaults

**Files:**
- Modify: `vibe_iterator/config.py`
- Test: `tests/test_config.py`

- [ ] **Step 1: Write failing config tests**

Add these tests near the existing rate-limit config tests in `tests/test_config.py`:

```python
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


```

- [ ] **Step 2: Run the failing tests**

Run:

```powershell
python -m pytest tests/test_config.py -q
```

Expected: tests fail because `Config.abuse_rate_limit` does not exist yet.

- [ ] **Step 3: Add the config model**

In `vibe_iterator/config.py`, add imports:

```python
import ipaddress
from urllib.parse import urlparse
```

Add this dataclass after `ScanTimingConfig`:

```python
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
```

Add this helper near `_validate_scan_timing_config`:

```python
def _is_local_or_private_target(target: str) -> bool:
    host = (urlparse(target).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private
```

Add `abuse_rate_limit` to `Config`:

```python
    # Abuse workflow probes
    abuse_rate_limit: AbuseRateLimitConfig = field(default_factory=AbuseRateLimitConfig)
```

- [ ] **Step 4: Add YAML parsing and validation**

Add this parser function near `_load_scan_timing_config`:

```python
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

    cfg = AbuseRateLimitConfig(**values)
    _validate_abuse_rate_limit_config(cfg)
    return cfg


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
```

Inside `load_config`, call the parser after scan timing is parsed and pass it into the `Config` constructor:

```python
    abuse_rate_limit = _load_abuse_rate_limit_config(yaml_data)
```

and:

```python
        abuse_rate_limit=abuse_rate_limit,
```

- [ ] **Step 5: Run tests and commit**

Run:

```powershell
python -m pytest tests/test_config.py -q
```

Expected: pass.

Commit:

```powershell
git add vibe_iterator/config.py tests/test_config.py
git commit -m "feat: add abuse rate limit config"
```

---

### Task 2: API Inventory Abuse Tags

**Files:**
- Modify: `vibe_iterator/api_inventory.py`
- Test: `tests/test_api_inventory.py`

- [ ] **Step 1: Write failing API Inventory tests**

Add these tests near existing `_risk_tags` coverage in `tests/test_api_inventory.py`:

```python
def test_api_inventory_tags_signup_contact_and_email_flows() -> None:
    signup = _endpoint_from_request(
        method="POST",
        url="http://localhost:3000/api/auth/signup",
        post_data='{"email":"a@example.com","password":"pw"}',
        content_type="application/json",
    )
    contact = _endpoint_from_request(
        method="POST",
        url="http://localhost:3000/api/contact",
        post_data='{"email":"a@example.com","message":"hello"}',
        content_type="application/json",
    )
    reset = _endpoint_from_request(
        method="POST",
        url="http://localhost:3000/api/auth/forgot-password",
        post_data='{"email":"a@example.com"}',
        content_type="application/json",
    )

    assert {"auth", "signup", "email_sending", "state_changing"}.issubset(set(signup.risk_tags))
    assert {"contact", "lead", "email_sending", "state_changing"}.issubset(set(contact.risk_tags))
    assert {"auth", "password_reset", "email_sending", "state_changing"}.issubset(set(reset.risk_tags))


def test_api_inventory_tags_verification_and_magic_link_flows() -> None:
    magic = _endpoint_from_request(
        method="POST",
        url="http://localhost:3000/api/auth/magic-link",
        post_data='{"email":"a@example.com"}',
        content_type="application/json",
    )
    resend = _endpoint_from_request(
        method="POST",
        url="http://localhost:3000/api/auth/resend-verification",
        post_data='{"email":"a@example.com"}',
        content_type="application/json",
    )

    assert {"auth", "magic_link", "email_sending", "state_changing"}.issubset(set(magic.risk_tags))
    assert {"auth", "verification", "email_sending", "state_changing"}.issubset(set(resend.risk_tags))
```

If `_endpoint_from_request` is not already present in the test module, add this helper:

```python
def _endpoint_from_request(
    *,
    method: str,
    url: str,
    post_data: str,
    content_type: str,
) -> ApiEndpoint:
    req = SimpleNamespace(
        method=method,
        url=url,
        headers={"content-type": content_type},
        post_data=post_data,
        response_status=200,
        response_headers={"content-type": "application/json"},
    )
    endpoint = endpoint_from_request(req, "http://localhost:3000")
    assert endpoint is not None
    return endpoint
```

Make sure the test file imports:

```python
from types import SimpleNamespace
from vibe_iterator.api_inventory import endpoint_from_request
```

- [ ] **Step 2: Run the failing tests**

Run:

```powershell
python -m pytest tests/test_api_inventory.py -q
```

Expected: new assertions fail because the new tags are not emitted yet.

- [ ] **Step 3: Add abuse keywords**

In `vibe_iterator/api_inventory.py`, extend `_RISK_KEYWORDS`:

```python
    "auth": ("auth", "login", "logout", "signup", "register", "reset", "forgot", "magic", "otp", "verify", "verification", "resend"),
    "signup": ("signup", "register", "createaccount", "createuser"),
    "contact": ("contact", "support", "message"),
    "lead": ("lead", "leads", "waitlist", "newsletter", "demo", "quote"),
    "password_reset": ("reset", "forgot", "passwordreset"),
    "magic_link": ("magic", "magiclink", "otp"),
    "verification": ("verify", "verification", "resend"),
    "email_sending": ("email", "mail", "contact", "support", "message", "reset", "forgot", "magic", "otp", "verify", "verification", "resend", "signup", "register"),
```

If duplicate `"auth"` already exists, merge the tuple instead of adding a second key.

- [ ] **Step 4: Add token normalization for hyphenated terms**

Modify `_risk_tokens` so combined tokens like `magic-link` and `forgot-password` are also available:

```python
def _risk_tokens(path: str, parameter_names: list[str]) -> set[str]:
    tokens = set()
    for value in [path, *parameter_names]:
        lowered = value.lower()
        tokens.update(token for token in re.split(r"[^A-Za-z0-9]+", lowered) if token)
        compact = re.sub(r"[^A-Za-z0-9]+", "", lowered)
        if compact:
            tokens.add(compact)
    return tokens
```

- [ ] **Step 5: Run tests and commit**

Run:

```powershell
python -m pytest tests/test_api_inventory.py -q
```

Expected: pass.

Commit:

```powershell
git add vibe_iterator/api_inventory.py tests/test_api_inventory.py
git commit -m "feat: tag abuse-prone API flows"
```

---

### Task 3: Scanner Unit Core

**Files:**
- Create: `vibe_iterator/scanners/abuse_rate_limit_check.py`
- Test: `tests/test_scanners/test_abuse_rate_limit_check.py`

- [ ] **Step 1: Write failing scanner unit tests**

Create `tests/test_scanners/test_abuse_rate_limit_check.py`:

```python
"""Unit tests for abuse_rate_limit_check scanner."""

from __future__ import annotations

from unittest.mock import MagicMock

from vibe_iterator.api_inventory import ApiEndpoint, ApiInventory, ApiParameter
from vibe_iterator.evidence.trace import TraceRecorder
from vibe_iterator.scanners.abuse_rate_limit_check import Scanner
from vibe_iterator.scanners.base import Severity


def _config(mode: str = "balanced", target: str = "http://localhost:3000") -> MagicMock:
    cfg = MagicMock()
    cfg.target = target
    cfg.backend_url = None
    cfg.stack.backend = "custom"
    cfg.scan_timing.between_active_probes_ms = 0
    cfg.abuse_rate_limit.mode = mode
    cfg.abuse_rate_limit.probe_email_domain = "vibe-iterator-test.invalid"
    cfg.abuse_rate_limit.include_contact_forms = True
    cfg.abuse_rate_limit.include_signup = True
    cfg.abuse_rate_limit.include_password_reset = True
    cfg.abuse_rate_limit.include_magic_link = True
    cfg.abuse_rate_limit.include_verification_resend = True
    cfg.abuse_rate_limit.verify_post_signup_access = True
    cfg.abuse_rate_limit.max_attempts_for_target.return_value = {
        "off": 0,
        "safe": 2,
        "balanced": 5,
        "aggressive": 10,
    }[mode]
    cfg.abuse_rate_limit.resolved_mode.return_value = mode
    return cfg


def _inventory(path: str, tags: list[str], params: list[str] | None = None) -> ApiInventory:
    return ApiInventory(
        generated_at="now",
        mode="auto",
        resolved_mode="safe",
        target="http://localhost:3000",
        endpoints=[
            ApiEndpoint(
                method="POST",
                url=f"http://localhost:3000{path}",
                origin="http://localhost:3000",
                path=path,
                normalized_path=path,
                parameters=[
                    ApiParameter(name=name, location="body", observed_values=["x"])
                    for name in (params or ["email"])
                ],
                risk_tags=tags,
                confidence="confirmed",
            )
        ],
    )


def test_scanner_metadata() -> None:
    scanner = Scanner()

    assert scanner.name == "abuse_rate_limit_check"
    assert scanner.category == "Abuse Prevention"
    assert scanner.requires_stack == ["any"]
    assert scanner.requires_second_account is False


def test_off_mode_records_skip_without_requests(monkeypatch) -> None:
    called = []
    monkeypatch.setattr(
        "vibe_iterator.scanners.abuse_rate_limit_check._post_json",
        lambda *args, **kwargs: called.append(args) or (200, {}, '{"ok":true}'),
    )
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory("/api/auth/signup", ["auth", "signup", "state_changing"]), "trace_recorder": recorder},
        config=_config(mode="off"),
    )

    assert findings == []
    assert called == []
    assert any(event["status"] == "skipped" for event in recorder.to_list())


def test_balanced_signup_rotating_emails_finding(monkeypatch) -> None:
    attempts = []

    def fake_post(url, payload, origin, timeout):
        attempts.append(payload["email"])
        return 200, {"content-type": "application/json"}, '{"message":"registered"}'

    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", fake_post)

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory("/api/auth/signup", ["auth", "signup", "state_changing"])},
        config=_config(mode="balanced"),
    )

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].evidence["abuse_flow"] == "signup_flood"
    assert findings[0].evidence["attempts_sent"] == 5
    assert findings[0].evidence["unique_emails_used"] == 5
    assert len(set(attempts)) == 5


def test_429_with_retry_after_passes(monkeypatch) -> None:
    calls = 0

    def fake_post(url, payload, origin, timeout):
        nonlocal calls
        calls += 1
        if calls == 3:
            return 429, {"retry-after": "60"}, '{"error":"rate limited"}'
        return 202, {"content-type": "application/json"}, '{"sent":true}'

    monkeypatch.setattr("vibe_iterator.scanners.abuse_rate_limit_check._post_json", fake_post)
    recorder = TraceRecorder()

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory("/api/contact", ["contact", "lead", "email_sending", "state_changing"]), "trace_recorder": recorder},
        config=_config(mode="balanced"),
    )

    assert findings == []
    events = recorder.to_list()
    assert events[0]["status"] == "passed"
    assert "HTTP 429" in events[0]["observed_behavior"]


def test_challenge_response_passes(monkeypatch) -> None:
    monkeypatch.setattr(
        "vibe_iterator.scanners.abuse_rate_limit_check._post_json",
        lambda *args, **kwargs: (403, {}, '{"error":"captcha required"}'),
    )

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory("/api/contact", ["contact", "email_sending", "state_changing"])},
        config=_config(mode="balanced"),
    )

    assert findings == []


def test_safe_mode_skips_weak_inventory_candidates(monkeypatch) -> None:
    called = []
    inv = ApiInventory(
        generated_at="now",
        mode="auto",
        resolved_mode="safe",
        target="https://example.com",
        endpoints=[
            ApiEndpoint(
                method="POST",
                url="https://example.com/api/contact",
                origin="https://example.com",
                path="/api/contact",
                normalized_path="/api/contact",
                risk_tags=["contact", "email_sending", "state_changing"],
                confidence="needs_review",
            )
        ],
    )
    monkeypatch.setattr(
        "vibe_iterator.scanners.abuse_rate_limit_check._post_json",
        lambda *args, **kwargs: called.append(args) or (200, {}, '{"ok":true}'),
    )

    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": inv},
        config=_config(mode="safe", target="https://example.com"),
    )

    assert findings == []
    assert called == []
```

- [ ] **Step 2: Run the failing tests**

Run:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check.py -q
```

Expected: import fails because the scanner file does not exist.

- [ ] **Step 3: Create the scanner with minimal complete behavior**

Create `vibe_iterator/scanners/abuse_rate_limit_check.py` with:

```python
"""Rotating-email abuse workflow scanner."""

from __future__ import annotations

import json
import time
import uuid
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from vibe_iterator.evidence.trace import TraceAction, TraceStatus
from vibe_iterator.scanners.base import BaseScanner, Finding, Severity

_REQUEST_TIMEOUT = 5
_ACCEPTED_STATUS = {200, 201, 202, 204}
_THROTTLE_STATUS = {429}
_CHALLENGE_TERMS = ("captcha", "challenge", "bot", "cooldown", "too many", "rate limit", "verify your email")
_ACCEPTED_TERMS = (
    "registered",
    "created",
    "success",
    "sent",
    "submitted",
    "received",
    "queued",
    "thank you",
    "message",
    "verification",
    "magic",
)


@dataclass(frozen=True)
class AbuseTarget:
    flow: str
    label: str
    path: str
    url: str
    payload_kind: str
    parameters: list[str] = field(default_factory=list)
    confidence: str = "confirmed"


@dataclass(frozen=True)
class AttemptResult:
    attempt: int
    email: str
    status: int | None
    headers: dict[str, str]
    body: str


class Scanner(BaseScanner):
    name = "abuse_rate_limit_check"
    category = "Abuse Prevention"
    stages = ["pre-deploy", "post-deploy"]
    requires_stack = ["any"]
    requires_second_account = False

    def run(self, session: Any, listeners: dict, config: Any) -> list[Finding]:
        findings: list[Finding] = []
        trace_recorder = listeners.get("trace_recorder")
        abuse_config = getattr(config, "abuse_rate_limit", None)
        target = config.target.rstrip("/")
        mode = abuse_config.resolved_mode(target) if abuse_config else "safe"
        max_attempts = abuse_config.max_attempts_for_target(target) if abuse_config else 2

        if mode == "off" or max_attempts <= 0:
            _record_skip(trace_recorder, "Abuse probes disabled", mode)
            return findings

        run_id = uuid.uuid4().hex[:8]
        targets = _candidate_targets(listeners.get("api_inventory"), config, mode)
        if not targets:
            _record_skip(trace_recorder, "No abuse-prone endpoints were found", mode)
            return findings

        origin = target
        for candidate in targets:
            attempts = _probe_candidate(candidate, config, origin, run_id, max_attempts)
            finding = _classify_candidate(self, candidate, attempts, mode, config)
            if finding is not None:
                findings.append(finding)
                _record_trace(trace_recorder, candidate, attempts, TraceStatus.FAILED, finding.id, finding.remediation)
            elif _throttle_or_challenge_seen(attempts):
                _record_trace(trace_recorder, candidate, attempts, TraceStatus.PASSED, None, None)
            else:
                _record_trace(trace_recorder, candidate, attempts, TraceStatus.INCONCLUSIVE, None, None)

        return findings
```

Then add the helper functions needed by the tests in the same file:

```python
def _candidate_targets(inventory: Any, config: Any, mode: str) -> list[AbuseTarget]:
    if inventory is None:
        return []
    targets: list[AbuseTarget] = []
    backend_base = (getattr(config, "backend_url", None) or config.target).rstrip("/")
    for endpoint in getattr(inventory, "endpoints", []):
        if str(getattr(endpoint, "method", "")).upper() != "POST":
            continue
        confidence = getattr(endpoint, "confidence", "confirmed") or "confirmed"
        if mode == "safe" and confidence != "confirmed":
            continue
        tags = {str(tag).lower() for tag in getattr(endpoint, "risk_tags", [])}
        path = getattr(endpoint, "path", "") or urlparse(getattr(endpoint, "url", "")).path
        flow = _flow_from_tags(tags, path)
        if flow is None:
            continue
        params = [getattr(parameter, "name", "") for parameter in getattr(endpoint, "parameters", [])]
        targets.append(AbuseTarget(
            flow=flow,
            label=_label_for_flow(flow),
            path=path,
            url=backend_base + path,
            payload_kind=flow,
            parameters=[name for name in params if name],
            confidence=confidence,
        ))
    return targets


def _flow_from_tags(tags: set[str], path: str) -> str | None:
    lowered = path.lower()
    if "signup" in tags or "signup" in lowered or "register" in lowered:
        return "signup_flood"
    if {"contact", "lead"} & tags or any(token in lowered for token in ("contact", "lead", "waitlist", "newsletter")):
        return "contact_form_flood"
    if "password_reset" in tags or "forgot" in lowered or "reset" in lowered:
        return "password_reset_flood"
    if "magic_link" in tags or "magic" in lowered or "otp" in lowered:
        return "magic_link_flood"
    if "verification" in tags or "verify" in lowered or "resend" in lowered:
        return "verification_resend_flood"
    return None


def _label_for_flow(flow: str) -> str:
    return {
        "signup_flood": "Signup rotating-email abuse",
        "contact_form_flood": "Contact form rotating-email abuse",
        "password_reset_flood": "Password reset rotating-email abuse",
        "magic_link_flood": "Magic link or OTP rotating-email abuse",
        "verification_resend_flood": "Verification resend rotating-email abuse",
    }[flow]


def _probe_candidate(candidate: AbuseTarget, config: Any, origin: str, run_id: str, max_attempts: int) -> list[AttemptResult]:
    attempts: list[AttemptResult] = []
    for index in range(1, max_attempts + 1):
        if index > 1:
            _sleep_between_probes(config)
        email = _probe_email(config, run_id, candidate.flow, index)
        payload = _payload_for(candidate, email)
        status, headers, body = _post_json(candidate.url, payload, origin, _REQUEST_TIMEOUT)
        attempts.append(AttemptResult(index, email, status, headers, body))
        if status in _THROTTLE_STATUS or _challenge_seen(body):
            break
    return attempts


def _probe_email(config: Any, run_id: str, flow: str, attempt: int) -> str:
    domain = getattr(getattr(config, "abuse_rate_limit", None), "probe_email_domain", "vibe-iterator-test.invalid")
    safe_flow = flow.replace("_", "-")
    return f"vi-abuse-{run_id}-{safe_flow}-{attempt}@{domain}"


def _payload_for(candidate: AbuseTarget, email: str) -> dict[str, Any]:
    if candidate.flow == "signup_flood":
        return {"email": email, "password": "VI_Abuse_Probe_12345!", "name": "Vibe Iterator Abuse Probe"}
    if candidate.flow == "contact_form_flood":
        return {
            "email": email,
            "name": "Vibe Iterator Probe",
            "message": "Security test message generated by Vibe Iterator with permission from the site owner.",
        }
    return {"email": email}


def _classify_candidate(
    scanner: BaseScanner,
    candidate: AbuseTarget,
    attempts: list[AttemptResult],
    mode: str,
    config: Any,
) -> Finding | None:
    if not attempts or _throttle_or_challenge_seen(attempts):
        return None
    accepted = [attempt for attempt in attempts if _accepted(attempt)]
    if len(accepted) != len(attempts):
        return None
    unique_emails = {attempt.email for attempt in attempts}
    if len(unique_emails) < len(attempts):
        return None

    severity = Severity.MEDIUM if candidate.flow != "contact_form_flood" else Severity.LOW
    title = {
        "signup_flood": "Signup flow accepts rotating emails without abuse throttling",
        "contact_form_flood": "Contact form accepts rotating sender emails without abuse throttling",
        "password_reset_flood": "Password reset accepts rotating emails without abuse throttling",
        "magic_link_flood": "Magic link or OTP flow accepts rotating emails without abuse throttling",
        "verification_resend_flood": "Verification resend accepts rotating emails without abuse throttling",
    }[candidate.flow]
    desc = (
        f"The scanner sent {len(attempts)} attempts to {candidate.path} using a different email each time. "
        "Every attempt appeared accepted and no throttle, cooldown, CAPTCHA, or challenge was observed."
    )
    evidence = {
        "proof_quality": "rotating_email_abuse_accepted",
        "abuse_flow": candidate.flow,
        "mode": mode,
        "endpoint": f"POST {candidate.path}",
        "attempts_sent": len(attempts),
        "unique_emails_used": len(unique_emails),
        "accepted_attempts": len(accepted),
        "throttle_detected": False,
        "challenge_detected": False,
        "retry_after_seen": None,
        "sample_request": {"method": "POST", "url": candidate.url, "json_shape": list(_payload_for(candidate, "redacted@example.test"))},
        "sample_response": {"status": attempts[-1].status, "json": _json_or_excerpt(attempts[-1].body)},
        "attempts": [_attempt_evidence(attempt) for attempt in attempts],
    }
    remediation = (
        f"We sent {len(attempts)} attempts from the same scanner client using {len(unique_emails)} different email addresses. "
        "The app accepted all attempts without throttling or challenge. Add IP, device, route, and session based throttling. "
        "Do not rely only on email-based limits because attackers can rotate emails."
    )
    return scanner.new_finding(
        scanner=scanner.name,
        severity=severity,
        title=title,
        description=desc,
        evidence=evidence,
        llm_prompt=scanner.build_llm_prompt(
            title=title,
            severity=severity,
            scanner=scanner.name,
            page=candidate.url,
            category=scanner.category,
            description=desc,
            evidence_summary=remediation,
            stack=getattr(getattr(config, "stack", None), "backend", "unknown"),
        ),
        remediation=remediation,
        category=scanner.category,
        page=candidate.url,
    )
```

Add the remaining helpers:

```python
def _accepted(attempt: AttemptResult) -> bool:
    if attempt.status not in _ACCEPTED_STATUS:
        return False
    body = attempt.body.lower()
    if not body:
        return attempt.status in {200, 201, 202, 204}
    return any(term in body for term in _ACCEPTED_TERMS)


def _throttle_or_challenge_seen(attempts: list[AttemptResult]) -> bool:
    return any(
        attempt.status in _THROTTLE_STATUS
        or "retry-after" in {key.lower(): value for key, value in attempt.headers.items()}
        or _challenge_seen(attempt.body)
        for attempt in attempts
    )


def _challenge_seen(body: str) -> bool:
    lowered = body.lower()
    return any(term in lowered for term in _CHALLENGE_TERMS)


def _attempt_evidence(attempt: AttemptResult) -> dict[str, Any]:
    return {
        "attempt": attempt.attempt,
        "email": _redact_email(attempt.email),
        "status": attempt.status,
        "response_excerpt": attempt.body[:500],
    }


def _redact_email(email: str) -> str:
    local, sep, domain = email.partition("@")
    if not sep:
        return "[redacted-email]"
    return f"{local[:18]}-redacted@{domain}"


def _record_skip(trace_recorder: Any | None, reason: str, mode: str) -> None:
    if trace_recorder is None:
        return
    trace_recorder.record(
        scanner="abuse_rate_limit_check",
        check_name="Rotating-email abuse probes",
        check_family="Abuse Prevention",
        target="configured abuse-prone endpoints",
        status=TraceStatus.SKIPPED,
        security_expectation="Signup and email-sending workflows should throttle rotating-email abuse.",
        common_exploit="Automated signup, contact, reset, or verification abuse by rotating email addresses",
        observed_behavior=reason,
        verdict_reason=f"Abuse probe mode was {mode}.",
        recommendation=None,
        metadata={"mode": mode},
    )


def _record_trace(
    trace_recorder: Any | None,
    candidate: AbuseTarget,
    attempts: list[AttemptResult],
    status: TraceStatus,
    finding_id: str | None,
    recommendation: str | None,
) -> None:
    if trace_recorder is None:
        return
    trace_recorder.record(
        scanner="abuse_rate_limit_check",
        check_name=candidate.label,
        check_family="Abuse Prevention",
        target=f"POST {candidate.path}",
        target_url=candidate.url,
        status=status,
        security_expectation="The endpoint should throttle or challenge rotating-email abuse.",
        common_exploit="Automated workflow abuse by changing email addresses each attempt",
        actions=[
            TraceAction(
                label=f"rotating email attempt {attempt.attempt}",
                request={"method": "POST", "url": candidate.url, "json": {"email": _redact_email(attempt.email)}},
                response={"status": attempt.status, "headers": attempt.headers, "json": _json_or_excerpt(attempt.body)},
            )
            for attempt in attempts
        ],
        observed_behavior=_observed_behavior(attempts, status),
        verdict_reason=_verdict_reason(status),
        recommendation=recommendation,
        finding_id=finding_id,
        metadata={"attempts": len(attempts), "abuse_flow": candidate.flow},
    )


def _observed_behavior(attempts: list[AttemptResult], status: TraceStatus) -> str:
    if status == TraceStatus.FAILED:
        return f"Sent {len(attempts)} rotating-email attempts and all appeared accepted."
    if status == TraceStatus.PASSED:
        return f"Rotating-email abuse was throttled or challenged by attempt {len(attempts)}."
    return "The endpoint did not provide enough signal to classify rotating-email abuse."


def _verdict_reason(status: TraceStatus) -> str:
    if status == TraceStatus.FAILED:
        return "The endpoint accepted rotating-email workflow attempts without abuse protection evidence."
    if status == TraceStatus.PASSED:
        return "The endpoint returned throttling, cooldown, or challenge evidence."
    return "The scanner avoids reporting when acceptance proof is ambiguous."


def _json_or_excerpt(body: str) -> Any:
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return {"body_excerpt": body[:500]}


def _sleep_between_probes(config: Any) -> None:
    timing = getattr(config, "scan_timing", None)
    delay_ms = getattr(timing, "between_active_probes_ms", 0)
    if isinstance(delay_ms, bool) or not isinstance(delay_ms, (int, float)):
        return
    if delay_ms > 0:
        time.sleep(delay_ms / 1000)


def _post_json(url: str, payload: dict[str, Any], origin: str, timeout: int) -> tuple[int | None, dict[str, str], str]:
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Origin": origin},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers = {key.lower(): value for key, value in resp.headers.items()}
            return resp.status, headers, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        headers = {key.lower(): value for key, value in exc.headers.items()}
        return exc.code, headers, body
    except Exception:
        return None, {}, ""
```

- [ ] **Step 4: Run tests and commit**

Run:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check.py -q
python -m ruff check vibe_iterator/scanners/abuse_rate_limit_check.py tests/test_scanners/test_abuse_rate_limit_check.py
```

Expected: pass.

Commit:

```powershell
git add vibe_iterator/scanners/abuse_rate_limit_check.py tests/test_scanners/test_abuse_rate_limit_check.py
git commit -m "feat: add abuse rate limit scanner core"
```

---

### Task 4: Proof Fixture And Real HTTP Tests

**Files:**
- Modify: `tests/fixtures/vulnerable_app/app.py`
- Create: `tests/test_scanners/test_abuse_rate_limit_check_proof.py`

- [ ] **Step 1: Add failing proof tests**

Create `tests/test_scanners/test_abuse_rate_limit_check_proof.py`:

```python
"""Proof tests for abuse_rate_limit_check against the vulnerable fixture app."""

from __future__ import annotations

from types import SimpleNamespace

from vibe_iterator.api_inventory import ApiEndpoint, ApiInventory, ApiParameter
from vibe_iterator.scanners.abuse_rate_limit_check import Scanner


def _config(base_url: str, mode: str = "balanced") -> SimpleNamespace:
    abuse = SimpleNamespace(
        mode=mode,
        probe_email_domain="vibe-iterator-test.invalid",
        include_contact_forms=True,
        include_signup=True,
        include_password_reset=True,
        include_magic_link=True,
        include_verification_resend=True,
        verify_post_signup_access=True,
        resolved_mode=lambda target: mode,
        max_attempts_for_target=lambda target: {"safe": 2, "balanced": 5, "aggressive": 10, "off": 0}[mode],
    )
    return SimpleNamespace(
        target=base_url,
        backend_url=None,
        stack=SimpleNamespace(backend="custom"),
        scan_timing=SimpleNamespace(between_active_probes_ms=0),
        abuse_rate_limit=abuse,
    )


def _inventory(base_url: str, path: str, tags: list[str]) -> ApiInventory:
    return ApiInventory(
        generated_at="now",
        mode="auto",
        resolved_mode="safe",
        target=base_url,
        endpoints=[
            ApiEndpoint(
                method="POST",
                url=f"{base_url}{path}",
                origin=base_url,
                path=path,
                normalized_path=path,
                parameters=[ApiParameter("email", "body", ["probe@example.com"])],
                risk_tags=tags,
                confidence="confirmed",
            )
        ],
    )


def test_proof_signup_accepts_rotating_emails(vuln_app) -> None:
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(vuln_app, "/api/abuse/signup-open", ["auth", "signup", "email_sending", "state_changing"])},
        config=_config(vuln_app),
    )

    assert len(findings) == 1
    assert findings[0].evidence["abuse_flow"] == "signup_flood"
    assert findings[0].evidence["accepted_attempts"] == 5


def test_proof_signup_rate_limited_passes(vuln_app) -> None:
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(vuln_app, "/api/abuse/signup-rate-limited", ["auth", "signup", "email_sending", "state_changing"])},
        config=_config(vuln_app),
    )

    assert findings == []


def test_proof_contact_accepts_rotating_sender_emails(vuln_app) -> None:
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(vuln_app, "/api/abuse/contact-open", ["contact", "lead", "email_sending", "state_changing"])},
        config=_config(vuln_app),
    )

    assert len(findings) == 1
    assert findings[0].evidence["abuse_flow"] == "contact_form_flood"


def test_proof_contact_rate_limited_passes(vuln_app) -> None:
    findings = Scanner().run(
        session=None,
        listeners={"api_inventory": _inventory(vuln_app, "/api/abuse/contact-rate-limited", ["contact", "lead", "email_sending", "state_changing"])},
        config=_config(vuln_app),
    )

    assert findings == []
```

- [ ] **Step 2: Run the failing proof tests**

Run:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check_proof.py -q
```

Expected: open fixture paths return 404 and tests fail.

- [ ] **Step 3: Add fixture endpoints**

In `tests/fixtures/vulnerable_app/app.py`, add these routes in `do_POST` before the final `else`:

```python
        elif path == "/api/abuse/signup-open":
            try:
                submitted = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                submitted = {}
            self._respond_json(201, {"registered": True, "email": submitted.get("email")})

        elif path == "/api/abuse/signup-rate-limited":
            _attempt_counts[path] = _attempt_counts.get(path, 0) + 1
            if _attempt_counts[path] >= 3:
                self._respond_json(429, {"error": "too many signup attempts"}, extra_headers={"Retry-After": "60"})
            else:
                self._respond_json(201, {"registered": True})

        elif path == "/api/abuse/contact-open":
            try:
                submitted = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                submitted = {}
            self._respond_json(202, {"submitted": True, "email": submitted.get("email")})

        elif path == "/api/abuse/contact-rate-limited":
            _attempt_counts[path] = _attempt_counts.get(path, 0) + 1
            if _attempt_counts[path] >= 3:
                self._respond_json(429, {"error": "too many contact submissions"}, extra_headers={"Retry-After": "60"})
            else:
                self._respond_json(202, {"submitted": True})
```

Also update the file docstring vulnerability list with:

```python
  - /api/abuse/signup-open, /api/abuse/signup-rate-limited, /api/abuse/contact-open, /api/abuse/contact-rate-limited - rotating-email signup/contact abuse positive and negative controls
```

- [ ] **Step 4: Run proof tests and commit**

Run:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check.py tests/test_scanners/test_abuse_rate_limit_check_proof.py -q
```

Expected: pass.

Commit:

```powershell
git add tests/fixtures/vulnerable_app/app.py tests/test_scanners/test_abuse_rate_limit_check_proof.py
git commit -m "test: prove rotating email abuse checks"
```

---

### Task 5: Registration, Server Metadata, And Route Override

**Files:**
- Modify: `vibe_iterator/config.py`
- Modify: `vibe_iterator/engine/runner.py`
- Modify: `vibe_iterator/server/routes.py`
- Test: `tests/test_config.py`
- Test: `tests/test_scanner_exposure_matrix.py`
- Test: `tests/test_server/test_routes.py`

- [ ] **Step 1: Write failing route tests**

Add to `tests/test_server/test_routes.py`:

```python
@pytest.mark.asyncio
async def test_start_scan_accepts_abuse_rate_limit_mode_override() -> None:
    cfg = _make_config()
    app = create_app(cfg)

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "abuse_rate_limit_mode": "safe"},
            )

    assert r.status_code == 200
    passed_config = MockRunner.call_args.args[0]
    assert passed_config.abuse_rate_limit.mode == "safe"


@pytest.mark.asyncio
async def test_start_scan_rejects_invalid_abuse_rate_limit_mode() -> None:
    app = create_app(_make_config())

    with patch("vibe_iterator.server.routes.ScanRunner") as MockRunner:
        mock_instance = MagicMock()
        mock_instance.get_result.return_value = None
        mock_instance.run = AsyncMock(return_value=_make_scan_result())
        MockRunner.return_value = mock_instance

        async with await _client(app) as c:
            r = await c.post(
                "/api/scan/start",
                json={"stage": "dev", "abuse_rate_limit_mode": "reckless"},
            )

    assert r.status_code == 400
    assert "abuse_rate_limit_mode" in r.json()["detail"]
MockRunner.assert_not_called()
```

Also add this config-stage test near the abuse rate limit config tests in `tests/test_config.py`:

```python
def test_abuse_rate_limit_check_stage_membership_after_registration(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "VIBE_ITERATOR_TEST_EMAIL=t@e.com\n"
        "VIBE_ITERATOR_TEST_PASSWORD=pw\n"
        "VIBE_ITERATOR_TARGET=http://localhost:3000\n",
        encoding="utf-8",
    )
    cfg = load_config(env_path=str(env))

    assert "abuse_rate_limit_check" not in cfg.scanners_for_stage("dev")
    assert "abuse_rate_limit_check" not in cfg.scanners_for_stage("safe-live")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("pre-deploy")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("post-deploy")
    assert "abuse_rate_limit_check" in cfg.scanners_for_stage("all")
```

If `_make_config()` lacks `abuse_rate_limit`, add:

```python
    cfg.abuse_rate_limit.mode = "auto"
```

- [ ] **Step 2: Run failing tests**

Run:

```powershell
python -m pytest tests/test_server/test_routes.py::test_start_scan_accepts_abuse_rate_limit_mode_override tests/test_server/test_routes.py::test_start_scan_rejects_invalid_abuse_rate_limit_mode -q
python -m pytest tests/test_config.py::test_abuse_rate_limit_check_stage_membership_after_registration -q
```

Expected: route model ignores or rejects the new field because it is not wired yet, and the stage membership test fails because the scanner is not in presets yet.

- [ ] **Step 3: Register scanner**

In `vibe_iterator/engine/runner.py`, add to `_SCANNER_MODULE_MAP` after `rate_limit_check`:

```python
    "abuse_rate_limit_check": "vibe_iterator.scanners.abuse_rate_limit_check",
```

- [ ] **Step 4: Add scanner to default stages and server metadata**

In `vibe_iterator/config.py`, add `"abuse_rate_limit_check"` after `"rate_limit_check"` in `pre-deploy`, `post-deploy`, and `all`. Do not add it to `dev` or `safe-live`.

In `vibe_iterator/server/routes.py`, add:

```python
_ABUSE_RATE_LIMIT_MODES = {"auto", "off", "safe", "balanced", "aggressive"}
```

Add `_SCANNER_META` entry near `rate_limit_check`:

```python
    "abuse_rate_limit_check": {
        "label": "Abuse Rate Limits",
        "requires_stack": ["any"], "requires_second_account": False,
        "category": "Abuse Prevention", "est_seconds": 45,
        "description": "Tests signup, contact, reset, magic-link, OTP, and verification flows for rotating-email abuse.",
    },
```

Add risk metadata:

```python
    "abuse_rate_limit_check": {"mutates_state": True, "risk_level": "high"},
```

Extend `StartScanRequest`:

```python
    abuse_rate_limit_mode: str | None = None
```

In `start_scan`, after the scan timing override block, add:

```python
    if body.abuse_rate_limit_mode is not None:
        if body.abuse_rate_limit_mode not in _ABUSE_RATE_LIMIT_MODES:
            valid = ", ".join(sorted(_ABUSE_RATE_LIMIT_MODES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid abuse_rate_limit_mode: '{body.abuse_rate_limit_mode}'. Valid modes: {valid}.",
            )
        config.abuse_rate_limit.mode = body.abuse_rate_limit_mode
```

- [ ] **Step 5: Run route and exposure tests**

Run:

```powershell
python -m pytest tests/test_server/test_routes.py tests/test_scanner_exposure_matrix.py -q
```

Expected: exposure tests may fail until docs coverage is added in Task 7. Route and config tests should pass.

- [ ] **Step 6: Commit route registration**

Commit only code and route tests:

```powershell
git add vibe_iterator/config.py vibe_iterator/engine/runner.py vibe_iterator/server/routes.py tests/test_config.py tests/test_server/test_routes.py
git commit -m "feat: register abuse rate limit scanner"
```

---

### Task 6: Dashboard Toggle

**Files:**
- Modify: `vibe_iterator/server/static/index.html`
- Modify: `vibe_iterator/server/static/js/app.js`
- Modify: `vibe_iterator/server/static/css/dashboard.css`
- Test: `tests/test_server/test_frontend_static_contracts.py`

- [ ] **Step 1: Write failing frontend contract test**

Add to `tests/test_server/test_frontend_static_contracts.py`:

```python
def test_dashboard_has_abuse_rate_limit_selector() -> None:
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "js" / "app.js").read_text(encoding="utf-8")

    assert 'id="abuse-rate-limit-mode"' in index
    assert "abuse_rate_limit_mode" in app_js
    assert "updateAbuseRateLimitWarning" in app_js
    assert "Aggressive mode may create test accounts or send test form submissions" in index
```

- [ ] **Step 2: Run failing test**

Run:

```powershell
python -m pytest tests/test_server/test_frontend_static_contracts.py::test_dashboard_has_abuse_rate_limit_selector -q
```

Expected: fail because selector and JS are absent.

- [ ] **Step 3: Add dashboard HTML**

In `vibe_iterator/server/static/index.html`, add after the API Intelligence warning:

```html
      <div class="api-intel-control abuse-rate-limit-control">
        <label for="abuse-rate-limit-mode">Abuse Protection Probes</label>
        <select id="abuse-rate-limit-mode" class="api-intel-select">
          <option value="auto" selected>auto</option>
          <option value="off">off</option>
          <option value="safe">safe</option>
          <option value="balanced">balanced</option>
          <option value="aggressive">aggressive</option>
        </select>
      </div>
      <p class="control-hint">
        Tests whether signup, contact, reset, and email-sending endpoints can be abused by changing email addresses.
      </p>
      <div class="api-intel-warning hidden" id="abuse-rate-limit-warning">
        Aggressive mode may create test accounts or send test form submissions. Use it only on apps you own or have permission to test.
      </div>
```

- [ ] **Step 4: Add dashboard JS**

In `vibe_iterator/server/static/js/app.js`, add in `initHomePage()` after the API Intelligence listener:

```javascript
  const abuseRateLimitMode = document.getElementById('abuse-rate-limit-mode');
  if (abuseRateLimitMode) {
    abuseRateLimitMode.addEventListener('change', updateAbuseRateLimitWarning);
    updateAbuseRateLimitWarning();
  }
```

Add helpers near `getApiIntelligenceMode()`:

```javascript
function getAbuseRateLimitMode() {
  return document.getElementById('abuse-rate-limit-mode')?.value || 'auto';
}

function updateAbuseRateLimitWarning() {
  const warning = document.getElementById('abuse-rate-limit-warning');
  if (!warning) return;
  warning.classList.toggle('hidden', getAbuseRateLimitMode() !== 'aggressive');
}
```

Add `abuse_rate_limit_mode: getAbuseRateLimitMode(),` to the JSON bodies in:

- `onStartScan()`
- `startDiscovery()`
- `startFirebaseScan()`

Example:

```javascript
      body: JSON.stringify({
        stage: _selectedStage,
        scanner_overrides: overrides,
        api_intelligence_mode: getApiIntelligenceMode(),
        scan_timing_profile: getScanTimingProfile(),
        abuse_rate_limit_mode: getAbuseRateLimitMode(),
      }),
```

- [ ] **Step 5: Add CSS only if spacing looks off**

If the new control needs spacing, add to `vibe_iterator/server/static/css/dashboard.css` near existing advanced control styles:

```css
.abuse-rate-limit-control {
  margin-top: 0.75rem;
}
```

- [ ] **Step 6: Run frontend tests and commit**

Run:

```powershell
python -m pytest tests/test_server/test_frontend_static_contracts.py tests/test_server/test_routes.py -q
```

Expected: pass.

Commit:

```powershell
git add vibe_iterator/server/static/index.html vibe_iterator/server/static/js/app.js vibe_iterator/server/static/css/dashboard.css tests/test_server/test_frontend_static_contracts.py
git commit -m "feat: add abuse probe dashboard controls"
```

---

### Task 7: Documentation And Exposure Gate

**Files:**
- Modify: `README.md`
- Modify: `docs/CONFIG.md`
- Modify: `docs/SCANNERS.md`
- Modify: `docs/SCANNER_COVERAGE.md`
- Test: `scripts/check_scanner_exposure.py`

- [ ] **Step 1: Update scanner docs**

In `docs/SCANNERS.md`, add `abuse_rate_limit_check` to the scanner table:

```markdown
| `abuse_rate_limit_check` | Abuse Prevention | pre-deploy, post-deploy | `["any"]` | `False` | 2 |
```

Add a section:

```markdown
### `abuse_rate_limit_check.py`

Tests whether signup, contact, waitlist, password reset, magic-link, OTP, and verification flows can be abused by changing email addresses across repeated attempts. It uses API Intelligence endpoints, observed POST bodies, and safe/balanced/aggressive mode settings.

Findings require runtime behavior proof: multiple unique-email attempts accepted without throttling, cooldown, CAPTCHA, challenge, or verification-gate evidence. Passed and skipped checks are recorded in the scan trace so reports show what was tested.
```

- [ ] **Step 2: Update coverage map**

In `docs/SCANNER_COVERAGE.md`, add to the index:

```markdown
| `abuse_rate_limit_check` | Abuse Rate Limits | Abuse Prevention | any | pre-deploy, post-deploy, all | mutates state | high |
```

Add detail section:

```markdown
### `abuse_rate_limit_check` - Abuse Rate Limits

- Tests signup, contact, waitlist, reset, magic-link, OTP, and verification flows for rotating-email abuse.
- Uses API Intelligence abuse tags and observed POST payloads to find real endpoints.
- Reports only when unique-email attempts are accepted without throttling, cooldown, CAPTCHA, challenge, or verification-gate evidence.
- Mutates state because it can create test accounts or submit test messages when enabled.
```

- [ ] **Step 3: Update CONFIG docs**

In `docs/CONFIG.md`, add `abuse_rate_limit_check` to `pre-deploy`, `post-deploy`, and `all` scanner lists near `rate_limit_check`.

Add this config block:

```yaml
abuse_rate_limit:
  mode: auto
  max_attempts_safe: 2
  max_attempts_balanced: 5
  max_attempts_aggressive: 10
  probe_email_domain: vibe-iterator-test.invalid
  include_contact_forms: true
  include_signup: true
  include_password_reset: true
  include_magic_link: true
  include_verification_resend: true
  verify_post_signup_access: true
```

Add plain-language mode docs:

```markdown
### Abuse Protection Probes

`abuse_rate_limit.mode` controls rotating-email abuse tests.

| Mode | Behavior |
| --- | --- |
| `auto` | Uses `balanced` for localhost/private targets and `safe` for public targets. |
| `off` | Skips abuse workflow probes. |
| `safe` | Uses low-noise confirmed endpoint probes, capped at 2 attempts per endpoint. |
| `balanced` | Uses 5 attempts per endpoint for owned local or staging apps. |
| `aggressive` | Uses the configured aggressive cap and may create test accounts or submit multiple test messages. |
```

- [ ] **Step 4: Update README**

In `README.md`, add a short feature bullet near the scanner coverage sections:

```markdown
- **Abuse Protection Probes** test whether signup, contact, reset, magic-link, OTP, and verification flows can be abused by changing email addresses across attempts. Public targets default to low-noise safe mode, while local targets default to balanced mode.
```

Add `abuse_rate_limit_check` to the preset lists where `rate_limit_check` appears in pre-deploy, post-deploy, and all examples.

- [ ] **Step 5: Run exposure gate and commit**

Run:

```powershell
python scripts\check_scanner_exposure.py
python -m pytest tests/test_scanner_exposure_matrix.py -q
```

Expected: pass with one more registered scanner than before.

Commit:

```powershell
git add README.md docs/CONFIG.md docs/SCANNERS.md docs/SCANNER_COVERAGE.md
git commit -m "docs: document abuse rate limit scanner"
```

---

### Task 8: Full Verification And Graph Refresh

**Files:**
- No source edits expected unless verification finds a defect.
- Generated: `graphify-out/` may change locally and should not be staged unless the repo intentionally tracks it.

- [ ] **Step 1: Run targeted scanner tests**

Run:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check.py tests/test_scanners/test_abuse_rate_limit_check_proof.py -q
```

Expected: all tests pass.

- [ ] **Step 2: Run integration contract tests**

Run:

```powershell
python -m pytest tests/test_config.py tests/test_api_inventory.py tests/test_server/test_routes.py tests/test_server/test_frontend_static_contracts.py tests/test_scanner_exposure_matrix.py -q
```

Expected: all tests pass.

- [ ] **Step 3: Run full suite and lint**

Run:

```powershell
python -m pytest -q
python -m ruff check .
```

Expected: full suite passes and ruff reports no issues.

- [ ] **Step 4: Run scanner exposure script**

Run:

```powershell
python scripts\check_scanner_exposure.py
```

Expected: no missing module, preset, metadata, or docs coverage gaps.

- [ ] **Step 5: Refresh Graphify**

Run:

```powershell
graphify update .
```

Expected: graph update completes and reports updated node, edge, and community counts.

- [ ] **Step 6: Commit final fixes if verification required any**

If Task 8 required source edits, inspect the changed files and commit only the implementation, test, and docs files that belong to this feature:

```powershell
git status --short
git add vibe_iterator tests docs README.md
git commit -m "fix: stabilize abuse rate limit scanner"
```

If Task 8 only changed generated local graph output, do not commit `graphify-out/`.

---

## Self-Review

Spec coverage:

- New scanner name, category, stages, stack, and risk metadata are covered in Tasks 3, 5, and 7.
- Safe, balanced, aggressive, and off controls are covered in Tasks 1, 5, and 6.
- API Intelligence abuse tags are covered in Task 2.
- Rotating email payloads, acceptance proof, throttling proof, and challenge detection are covered in Task 3.
- Real signup and contact proof tests are covered in Task 4.
- Trace reporting is covered in Task 3.
- Docs and scanner exposure coverage are covered in Task 7.
- Full verification and graph refresh are covered in Task 8.

Explicitly out of scope for this first implementation:

- Deep browser-based post-signup verification-gate proof is not part of this implementation unless Task 3 can infer session proof from direct response data. The scanner should still include config and finding vocabulary for this check, but implementation should not claim browser proof until a dedicated e2e path exists.
