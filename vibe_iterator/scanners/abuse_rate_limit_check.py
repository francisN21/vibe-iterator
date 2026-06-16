"""Rotating-email abuse workflow scanner."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from vibe_iterator.evidence.trace import TraceAction, TraceStatus, redact_value
from vibe_iterator.scanners.base import BaseScanner, Finding, Severity

_FLOW_TITLES = {
    "signup_flood": "Signup flow accepts rotating emails without abuse throttling",
    "contact_form_flood": "Contact form accepts rotating sender emails without abuse throttling",
    "password_reset_flood": "Password reset accepts rotating emails without abuse throttling",
    "magic_link_flood": "Magic link or OTP flow accepts rotating emails without abuse throttling",
    "verification_resend_flood": "Verification resend accepts rotating emails without abuse throttling",
}
_FLOW_LABELS = {
    "signup_flood": "Signup",
    "contact_form_flood": "Contact form",
    "password_reset_flood": "Password reset",
    "magic_link_flood": "Magic link or OTP",
    "verification_resend_flood": "Verification resend",
}
_FLOW_FLAGS = {
    "signup_flood": "include_signup",
    "contact_form_flood": "include_contact_forms",
    "password_reset_flood": "include_password_reset",
    "magic_link_flood": "include_magic_link",
    "verification_resend_flood": "include_verification_resend",
}
_FLOW_TAGS = {
    "signup_flood": {"signup"},
    "contact_form_flood": {"contact", "lead"},
    "password_reset_flood": {"password_reset"},
    "magic_link_flood": {"magic_link"},
    "verification_resend_flood": {"verification"},
}
_ACCEPTED_STATUSES = set(range(200, 300))
_ACCEPTANCE_SIGNALS = (
    "accepted",
    "account created",
    "created",
    "email sent",
    "link sent",
    "magic link",
    "message received",
    "queued",
    "received",
    "registered",
    "reset link",
    "sent",
    "submitted",
    "success",
    "thank you",
    "verification email",
)
_THROTTLE_CHALLENGE_SIGNALS = (
    "too many",
    "rate limit",
    "ratelimit",
    "cooldown",
    "captcha",
    "challenge",
    "bot",
    "verify your email",
)
_DEFAULT_TIMEOUT_SECONDS = 3.0
_PASSWORD = "VI_Abuse_Probe_12345!"


@dataclass(frozen=True)
class _Candidate:
    endpoint: Any
    flow: str

    @property
    def path(self) -> str:
        return getattr(self.endpoint, "path", "") or urlparse(getattr(self.endpoint, "url", "")).path

    @property
    def normalized_path(self) -> str:
        return getattr(self.endpoint, "normalized_path", "") or self.path

    @property
    def confidence(self) -> str:
        return str(getattr(self.endpoint, "confidence", "") or "")


@dataclass(frozen=True)
class _ProbeResult:
    status: int | None
    headers: dict[str, str]
    body: str
    accepted: bool
    ambiguous: bool
    protected: bool
    retry_after: str | None


class Scanner(BaseScanner):
    """Probe rotating-email abuse controls on inventory-discovered workflows."""

    name = "abuse_rate_limit_check"
    category = "Abuse Prevention"
    stages = ["pre-deploy", "post-deploy"]
    requires_stack = ["any"]
    requires_second_account = False

    def run(self, session: Any, listeners: dict[str, Any], config: Any) -> list[Finding]:
        """Run rotating-email probes against API Inventory POST endpoints."""
        abuse_config = getattr(config, "abuse_rate_limit", None)
        target = str(getattr(config, "target", "")).rstrip("/")
        mode = _resolved_mode(abuse_config, target)
        trace_recorder = listeners.get("trace_recorder")

        if mode == "off":
            _record_trace(
                trace_recorder,
                check_name="Rotating-email abuse probes",
                target="API Inventory abuse-prone POST endpoints",
                status=TraceStatus.SKIPPED,
                observed_behavior="Abuse rate limit scanner mode is off.",
                verdict_reason="The scanner skipped all rotating-email workflow probes by configuration.",
            )
            return []

        attempts = _max_attempts(abuse_config, target, mode)
        if attempts <= 0:
            _record_trace(
                trace_recorder,
                check_name="Rotating-email abuse probes",
                target="API Inventory abuse-prone POST endpoints",
                status=TraceStatus.SKIPPED,
                observed_behavior="Configured attempt cap is zero.",
                verdict_reason="No probes were sent because the selected mode allows zero attempts.",
                metadata={"mode": mode},
            )
            return []

        candidates = _inventory_candidates(listeners.get("api_inventory"))
        if not candidates:
            _record_trace(
                trace_recorder,
                check_name="Rotating-email abuse probes",
                target="API Inventory abuse-prone POST endpoints",
                status=TraceStatus.SKIPPED,
                observed_behavior="No abuse-prone API Inventory POST endpoints were found.",
                verdict_reason="Candidate discovery did not identify signup, contact, reset, magic-link, or verification flows.",
                metadata={"mode": mode},
            )
            return []

        findings: list[Finding] = []
        run_id = uuid.uuid4().hex[:8]
        backend_base = (getattr(config, "backend_url", None) or target).rstrip("/")
        origin = target
        for candidate in candidates:
            if mode == "safe" and candidate.confidence != "confirmed":
                _record_skip_candidate(
                    trace_recorder,
                    candidate,
                    mode,
                    "Safe mode only probes confirmed API Inventory endpoints.",
                )
                continue

            flag = _FLOW_FLAGS[candidate.flow]
            if abuse_config is not None and not bool(getattr(abuse_config, flag, True)):
                _record_skip_candidate(
                    trace_recorder,
                    candidate,
                    mode,
                    f"{flag} is disabled.",
                )
                continue

            finding = _probe_candidate(
                scanner=self,
                candidate=candidate,
                attempts=attempts,
                run_id=run_id,
                base=backend_base,
                origin=origin,
                mode=mode,
                config=config,
                trace_recorder=trace_recorder,
            )
            if finding is not None:
                findings.append(finding)

        return findings


def _resolved_mode(abuse_config: Any, target: str) -> str:
    if abuse_config is None:
        return "balanced"
    resolved = getattr(abuse_config, "resolved_mode", None)
    if callable(resolved):
        return str(resolved(target))
    return str(getattr(abuse_config, "mode", "balanced"))


def _max_attempts(abuse_config: Any, target: str, mode: str) -> int:
    if abuse_config is not None:
        configured = getattr(abuse_config, "max_attempts_for_target", None)
        if callable(configured):
            return int(configured(target))
        field = f"max_attempts_{mode}"
        if hasattr(abuse_config, field):
            return int(getattr(abuse_config, field))
    return {"safe": 2, "balanced": 5, "aggressive": 10}.get(mode, 5)


def _inventory_candidates(inventory: Any) -> list[_Candidate]:
    if inventory is None:
        return []

    candidates: list[_Candidate] = []
    seen: set[tuple[str, str]] = set()
    for endpoint in getattr(inventory, "endpoints", []):
        if str(getattr(endpoint, "method", "")).upper() != "POST":
            continue
        flow = _flow_for_endpoint(endpoint)
        if flow is None:
            continue
        normalized_path = getattr(endpoint, "normalized_path", "") or getattr(endpoint, "path", "")
        key = (flow, normalized_path)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(_Candidate(endpoint=endpoint, flow=flow))
    return candidates


def _flow_for_endpoint(endpoint: Any) -> str | None:
    tags = {str(tag).lower() for tag in getattr(endpoint, "risk_tags", [])}
    path = (getattr(endpoint, "path", "") or urlparse(getattr(endpoint, "url", "")).path).lower()
    if _has_flow_tag(tags, "signup_flood"):
        return "signup_flood"
    if _has_flow_tag(tags, "contact_form_flood"):
        return "contact_form_flood"
    if _has_flow_tag(tags, "password_reset_flood"):
        return "password_reset_flood"
    if _has_flow_tag(tags, "magic_link_flood"):
        return "magic_link_flood"
    if _has_flow_tag(tags, "verification_resend_flood"):
        return "verification_resend_flood"

    if not _has_body_email_parameter(endpoint):
        return None

    if _has_path_signal(path, ("signup", "sign-up", "register", "create-account", "create-user")):
        return "signup_flood"
    if _has_path_signal(path, ("contact", "support", "lead", "leads", "waitlist", "newsletter", "demo", "quote")):
        return "contact_form_flood"
    if _has_path_signal(path, ("forgot", "reset-password", "password-reset")):
        return "password_reset_flood"
    if _has_path_signal(path, ("magic", "magic-link", "otp")):
        return "magic_link_flood"
    if _has_path_signal(path, ("auth/verify", "auth/resend", "resend-verification", "verification")):
        return "verification_resend_flood"
    return None


def _has_flow_tag(tags: set[str], flow: str) -> bool:
    return bool(tags & _FLOW_TAGS[flow])


def _has_body_email_parameter(endpoint: Any) -> bool:
    for parameter in getattr(endpoint, "parameters", []):
        name = str(getattr(parameter, "name", "")).lower()
        location = str(getattr(parameter, "location", "")).lower()
        if name == "email" and location == "body":
            return True
    return False


def _has_path_signal(path: str, signals: tuple[str, ...]) -> bool:
    return any(signal in path for signal in signals)


def _probe_candidate(
    *,
    scanner: Scanner,
    candidate: _Candidate,
    attempts: int,
    run_id: str,
    base: str,
    origin: str,
    mode: str,
    config: Any,
    trace_recorder: Any | None,
) -> Finding | None:
    url = _absolute_url(base, candidate.path)
    timeout = _request_timeout(config)
    delay_ms = _between_probe_delay(config)
    actions: list[TraceAction] = []
    results: list[_ProbeResult] = []
    domain = getattr(getattr(config, "abuse_rate_limit", None), "probe_email_domain", "vibe-iterator-test.invalid")

    for attempt in range(1, attempts + 1):
        if attempt > 1 and delay_ms > 0:
            time.sleep(delay_ms / 1000)
        email = f"vi-abuse-{run_id}-{candidate.flow}-{attempt}@{domain}"
        payload = _payload_for_flow(candidate.flow, email)
        status, headers, body = _post_json(
            url,
            payload,
            {"Content-Type": "application/json", "Origin": origin},
            timeout,
        )
        result = _classify_response(status, headers, body)
        results.append(result)
        actions.append(_trace_action(attempt, url, payload, status, headers, body))

        if result.protected:
            _record_trace(
                trace_recorder,
                check_name=f"{_FLOW_LABELS[candidate.flow]} rotating-email abuse",
                target=f"POST {candidate.normalized_path}",
                target_url=url,
                status=TraceStatus.PASSED,
                actions=actions,
                observed_behavior=_protected_observed_behavior(result, attempt),
                verdict_reason="The endpoint showed throttle, cooldown, CAPTCHA, challenge, or verification-wall evidence.",
                metadata={"mode": mode, "attempts": len(actions), "flow": candidate.flow},
            )
            return None

        if result.ambiguous:
            _record_trace(
                trace_recorder,
                check_name=f"{_FLOW_LABELS[candidate.flow]} rotating-email abuse",
                target=f"POST {candidate.normalized_path}",
                target_url=url,
                status=TraceStatus.INCONCLUSIVE,
                actions=actions,
                observed_behavior=f"Attempt {attempt} returned HTTP {status} without workflow acceptance evidence.",
                verdict_reason="The scanner avoids reporting when HTTP status and body content are ambiguous.",
                metadata={"mode": mode, "attempts": len(actions), "flow": candidate.flow},
            )
            return None

    if len(results) == attempts and all(result.accepted for result in results):
        finding = _finding(scanner, candidate, url, mode, results, domain, config)
        _record_trace(
            trace_recorder,
            check_name=f"{_FLOW_LABELS[candidate.flow]} rotating-email abuse",
            target=f"POST {candidate.normalized_path}",
            target_url=url,
            status=TraceStatus.FAILED,
            actions=actions,
            observed_behavior=(
                f"Sent {attempts} attempts from the same scanner client using {attempts} unique email addresses; "
                "all were accepted without throttle or challenge evidence."
            ),
            verdict_reason="The endpoint accepted the full rotating-email probe set.",
            recommendation=(
                f"We sent {attempts} {_FLOW_LABELS[candidate.flow].lower()} attempts from the same scanner client "
                f"using {attempts} different email addresses. Add IP, device, route, and session based throttling."
            ),
            finding_id=finding.id,
            metadata={"mode": mode, "attempts": attempts, "flow": candidate.flow},
        )
        return finding

    _record_trace(
        trace_recorder,
        check_name=f"{_FLOW_LABELS[candidate.flow]} rotating-email abuse",
        target=f"POST {candidate.normalized_path}",
        target_url=url,
        status=TraceStatus.INCONCLUSIVE,
        actions=actions,
        observed_behavior="The endpoint did not provide enough consistent signal to classify rotating-email abuse.",
        verdict_reason="Not all attempts were clearly accepted, and no explicit protection signal was observed.",
        metadata={"mode": mode, "attempts": len(actions), "flow": candidate.flow},
    )
    return None


def _classify_response(status: int | None, headers: dict[str, str], body: str) -> _ProbeResult:
    lower_headers = {str(key).lower(): str(value) for key, value in headers.items()}
    body_lower = (body or "").lower()
    retry_after = lower_headers.get("retry-after")
    protected = (
        status == 429
        or retry_after is not None
        or any(signal in body_lower for signal in _THROTTLE_CHALLENGE_SIGNALS)
    )
    if protected:
        return _ProbeResult(status, lower_headers, body, accepted=False, ambiguous=False, protected=True, retry_after=retry_after)

    accepted_status = status in _ACCEPTED_STATUSES
    body_acceptance = any(signal in body_lower for signal in _ACCEPTANCE_SIGNALS)
    accepted = bool(accepted_status and body_acceptance)
    ambiguous = bool(accepted_status and not accepted)
    if status is None:
        ambiguous = True
    return _ProbeResult(status, lower_headers, body, accepted=accepted, ambiguous=ambiguous, protected=False, retry_after=None)


def _payload_for_flow(flow: str, email: str) -> dict[str, str]:
    if flow == "signup_flood":
        return {"email": email, "password": _PASSWORD, "name": "Vibe Iterator Abuse Probe"}
    if flow == "contact_form_flood":
        return {
            "email": email,
            "name": "Vibe Iterator Probe",
            "message": "Security test message generated by Vibe Iterator with permission from the site owner.",
        }
    return {"email": email}


def _finding(
    scanner: Scanner,
    candidate: _Candidate,
    url: str,
    mode: str,
    results: list[_ProbeResult],
    domain: str,
    config: Any,
) -> Finding:
    attempts = len(results)
    title = _FLOW_TITLES[candidate.flow]
    endpoint = f"POST {candidate.normalized_path}"
    description = (
        f"{_FLOW_LABELS[candidate.flow]} accepted {attempts} rotating-email attempts from the same scanner client. "
        "An attacker can automate this workflow by changing the email address on each request. "
        "Rate limits should be enforced by route, IP or device signal, and session context instead of only by email."
    )
    evidence = {
        "proof_quality": "rotating_email_abuse_accepted",
        "abuse_flow": candidate.flow,
        "mode": mode,
        "endpoint": endpoint,
        "attempts_sent": attempts,
        "unique_emails_used": attempts,
        "accepted_attempts": attempts,
        "throttle_detected": False,
        "challenge_detected": False,
        "retry_after_seen": None,
        "sample_request": {
            "method": "POST",
            "url": url,
            "json_shape": list(_payload_for_flow(candidate.flow, _redacted_email(1, domain)).keys()),
        },
        "sample_response": {
            "status": results[0].status,
            "json": redact_value(_json_or_excerpt(results[0].body)),
        },
        "attempts": [
            {
                "attempt": index + 1,
                "email": _redacted_email(index + 1, domain),
                "status": result.status,
                "response_excerpt": redact_value((result.body or "")[:300]),
            }
            for index, result in enumerate(results)
        ],
    }
    stack = getattr(getattr(config, "stack", None), "backend", "unknown")
    return scanner.new_finding(
        scanner=scanner.name,
        severity=Severity.MEDIUM,
        title=title,
        description=description,
        evidence=evidence,
        llm_prompt=scanner.build_llm_prompt(
            title=title,
            severity=Severity.MEDIUM,
            scanner=scanner.name,
            page=url,
            category=scanner.category,
            description=description,
            evidence_summary=(
                f"{attempts} rotating-email attempts to {endpoint} were accepted with statuses "
                f"{[result.status for result in results]} and no throttle or challenge evidence."
            ),
            stack=stack,
        ),
        remediation=(
            "**What to fix:** Add abuse throttling to this email-driven workflow.\n\n"
            "**How to fix:** Rate-limit by route plus IP/device/session context, and keep email-based limits as only one layer. "
            "Return HTTP 429 with Retry-After, or require a CAPTCHA/challenge before accepting more submissions.\n\n"
            "**Verify the fix:** Re-run abuse_rate_limit_check; rotating-email probes should be throttled or challenged before the mode cap."
        ),
        category=scanner.category,
        page=url,
    )


def _record_skip_candidate(
    trace_recorder: Any | None,
    candidate: _Candidate,
    mode: str,
    reason: str,
) -> None:
    _record_trace(
        trace_recorder,
        check_name=f"{_FLOW_LABELS[candidate.flow]} rotating-email abuse",
        target=f"POST {candidate.normalized_path}",
        target_url=getattr(candidate.endpoint, "url", None),
        status=TraceStatus.SKIPPED,
        observed_behavior=reason,
        verdict_reason="The candidate endpoint was not probed.",
        metadata={"mode": mode, "flow": candidate.flow, "confidence": candidate.confidence},
    )


def _record_trace(
    trace_recorder: Any | None,
    *,
    check_name: str,
    target: str,
    status: TraceStatus,
    observed_behavior: str,
    verdict_reason: str,
    target_url: str | None = None,
    actions: list[TraceAction] | None = None,
    recommendation: str | None = None,
    finding_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    if trace_recorder is None:
        return
    trace_recorder.record(
        scanner="abuse_rate_limit_check",
        check_name=check_name,
        check_family="Abuse Prevention",
        target=target,
        target_url=target_url,
        status=status,
        security_expectation="The route should throttle or challenge rotating-email abuse.",
        common_exploit="Automated signup/contact/reset abuse by rotating email addresses",
        actions=actions or [],
        observed_behavior=observed_behavior,
        verdict_reason=verdict_reason,
        recommendation=recommendation,
        finding_id=finding_id,
        metadata=metadata or {},
    )


def _trace_action(
    attempt: int,
    url: str,
    payload: dict[str, str],
    status: int | None,
    headers: dict[str, str],
    body: str,
) -> TraceAction:
    return TraceAction(
        label=f"rotating-email attempt {attempt}",
        request={"method": "POST", "url": url, "json": payload},
        response={"status": status, "headers": headers, "json": _json_or_excerpt(body)},
    )


def _protected_observed_behavior(result: _ProbeResult, attempt: int) -> str:
    if result.status == 429:
        suffix = " with Retry-After" if result.retry_after else ""
        return f"Attempt {attempt} returned HTTP 429{suffix}."
    if result.retry_after:
        return f"Attempt {attempt} included Retry-After."
    return f"Attempt {attempt} returned throttle, cooldown, CAPTCHA, challenge, or verification evidence."


def _json_or_excerpt(body: str) -> Any:
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return {"body_excerpt": (body or "")[:500]}


def _redacted_email(attempt: int, domain: str) -> str:
    return f"vi-abuse-redacted-{attempt}@{domain}"


def _absolute_url(base: str, path: str) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return f"{base}{path if path.startswith('/') else '/' + path}"


def _request_timeout(config: Any) -> float:
    timing = getattr(config, "scan_timing", None)
    value = getattr(timing, "request_timeout_seconds", _DEFAULT_TIMEOUT_SECONDS)
    try:
        return float(value)
    except (TypeError, ValueError):
        return _DEFAULT_TIMEOUT_SECONDS


def _between_probe_delay(config: Any) -> int:
    timing = getattr(config, "scan_timing", None)
    value = getattr(timing, "between_active_probes_ms", 0)
    return value if isinstance(value, int) and value > 0 else 0


def _post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> tuple[int | None, dict[str, str], str]:
    """POST JSON with urllib and return status, lower-case headers, and response body."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            response_headers = {str(key).lower(): str(value) for key, value in resp.headers.items()}
            return resp.status, response_headers, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        response_headers = {str(key).lower(): str(value) for key, value in (exc.headers or {}).items()}
        return exc.code, response_headers, body
    except Exception:
        return None, {}, ""
