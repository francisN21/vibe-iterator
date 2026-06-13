"""Rate limit check scanner — detects missing rate limiting, lockout DoS, and missing Retry-After."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from vibe_iterator.evidence.trace import TraceAction, TraceStatus
from vibe_iterator.scanners.base import BaseScanner, Finding, Severity

_PROBE_BODY = json.dumps({
    "email": "probe@vibe-iterator-test.invalid",
    "password": "VI_PROBE_xXx",
}).encode()
_REQUEST_TIMEOUT = 3
_BURST_COUNT = 10
_DEEP_SCAN_CAP = 20
_LOCKOUT_BODY_SIGNALS = ("locked", "suspended", "too many attempts", "too many requests")
_AUTH_ROUTE_BODY_SIGNALS = (
    "invalid credentials",
    "invalid password",
    "invalid email",
    "bad credentials",
    "registered",
    "password",
    "email",
    "otp",
    "magic link",
    "verification",
    "verify",
    "rate limit",
    "too many attempts",
    "locked",
)
_ROUTE_ECHO_BODY_SIGNALS = (
    "cannot get",
    "cannot post",
    "cannot put",
    "cannot patch",
    "cannot delete",
    "not found",
    "no route",
    "route not found",
    "unknown endpoint",
    "endpoint not found",
)

_AUTH_ENDPOINTS: list[tuple[list[str], str]] = [
    (["/api/auth/login", "/api/login", "/auth/login"], "Login"),
    (["/api/auth/forgot-password", "/api/auth/reset-password", "/api/reset-password"], "Password Reset"),
    (["/api/auth/signup", "/api/auth/register", "/api/register"], "Signup"),
    (["/api/auth/otp", "/api/auth/magic-link"], "OTP / Magic Link"),
    (["/api/auth/verify", "/api/auth/resend"], "Email Verification"),
    (["/auth/v1/token?grant_type=password"], "Supabase Auth"),
]


class Scanner(BaseScanner):
    """Two-pass probe for rate limiting across all auth-sensitive endpoints."""

    name = "rate_limit_check"
    category = "Rate Limiting"
    stages = ["pre-deploy", "post-deploy"]
    requires_stack = ["any"]
    requires_second_account = False

    def run(self, session: Any, listeners: dict, config: Any) -> list[Finding]:
        findings: list[Finding] = []
        target = config.target.rstrip("/")
        backend_base = (getattr(config, "backend_url", None) or target).rstrip("/")
        stack = config.stack.backend if hasattr(config, "stack") else "unknown"
        trace_recorder = listeners.get("trace_recorder")
        # Origin is always the frontend URL — what the browser sends when hitting the backend
        origin = target

        probed_paths: set[str] = set()
        for path, label, inventory_evidence in _inventory_auth_paths(listeners.get("api_inventory")):
            if path in probed_paths:
                continue
            probed_paths.add(path)
            _probe_endpoint(
                backend_base,
                path,
                label,
                stack,
                findings,
                self,
                origin,
                inventory_evidence,
                trace_recorder=trace_recorder,
                config=config,
            )

        for path_variants, label in _AUTH_ENDPOINTS:
            unprobed_variants = [path for path in path_variants if path not in probed_paths]
            if not unprobed_variants:
                continue
            path = _find_active_path(backend_base, unprobed_variants, origin)
            if path is None:
                _record_skipped_auth_group(trace_recorder, label, unprobed_variants)
                continue
            if path in probed_paths:
                continue
            probed_paths.add(path)
            _probe_endpoint(
                backend_base,
                path,
                label,
                stack,
                findings,
                self,
                origin,
                trace_recorder=trace_recorder,
                config=config,
            )

        if getattr(config, "rate_limit_deep_scan", False):
            network = listeners.get("network")
            if network:
                extra: list[str] = []
                seen_paths: set[str] = set(probed_paths)
                for req in network.get_requests():
                    # Network requests come from the browser hitting the frontend
                    if req.method != "POST" or not req.url.startswith(target):
                        continue
                    path = req.url[len(target):]
                    if path and path not in seen_paths:
                        seen_paths.add(path)
                        extra.append(path)
                    if len(extra) >= _DEEP_SCAN_CAP:
                        break
                for path in extra:
                    label = path.rstrip("/").split("/")[-1].replace("-", " ").title()
                    _probe_endpoint(
                        backend_base,
                        path,
                        label,
                        stack,
                        findings,
                        self,
                        origin,
                        trace_recorder=trace_recorder,
                        config=config,
                    )

        return findings


def _inventory_auth_paths(inventory: Any) -> list[tuple[str, str, dict[str, str]]]:
    if inventory is None:
        return []

    paths: list[tuple[str, str, dict[str, str]]] = []
    for endpoint in getattr(inventory, "endpoints", []):
        method = str(getattr(endpoint, "method", "")).upper()
        if method != "POST":
            continue

        risk_tags = {str(tag).lower() for tag in getattr(endpoint, "risk_tags", [])}
        path = getattr(endpoint, "path", "") or urlparse(getattr(endpoint, "url", "")).path
        if not path or ("auth" not in risk_tags and not _is_auth_path(path)):
            continue
        if "state_changing" not in risk_tags and not _is_auth_path(path):
            continue

        normalized = getattr(endpoint, "normalized_path", path)
        label = path.rstrip("/").split("/")[-1].replace("-", " ").replace("_", " ").title() or "Auth"
        paths.append((
            path,
            label,
            {
                "inventory_source": ",".join(getattr(endpoint, "sources", [])),
                "inventory_confidence": getattr(endpoint, "confidence", "") or "",
                "inventory_endpoint": f"{method} {normalized}",
            },
        ))

    return paths


def _is_auth_path(path: str) -> bool:
    lowered = path.lower().rstrip("/")
    return any(fragment in lowered for variants, _label in _AUTH_ENDPOINTS for fragment in variants)


def _find_active_path(base: str, variants: list[str], origin: str) -> str | None:
    """Return first path variant with route-specific evidence, or None."""
    for path in variants:
        code, _headers, body = _post_full(base + path, origin)
        if code not in (404, 405, 501, None):
            if _needs_route_specific_body_evidence(code) and not _has_auth_route_evidence(body, path):
                continue
            return path
    return None


def _needs_route_specific_body_evidence(code: int | None) -> bool:
    return code is not None and 400 <= code < 500 and code != 429


def _has_auth_route_evidence(body: str, path: str) -> bool:
    """Return whether a 401/403 body looks route-specific instead of catch-all auth middleware."""
    body_lower = body.lower()
    if not body_lower:
        return False
    if body_lower.strip() in {"unauthorized", '{"error": "unauthorized"}', '{"error":"unauthorized"}'}:
        return False
    if _looks_like_route_echo(body_lower, path):
        return False
    return any(signal in _body_without_requested_path(body_lower, path) for signal in _AUTH_ROUTE_BODY_SIGNALS)


def _looks_like_route_echo(body_lower: str, path: str) -> bool:
    """Return whether an error body appears to be a generic router fallback for this path."""
    if not any(signal in body_lower for signal in _ROUTE_ECHO_BODY_SIGNALS):
        return False

    path_lower = path.lower()
    path_segments = [segment for segment in path_lower.split("/") if segment]
    path_needles = {path_lower, path_lower.strip("/"), " ".join(path_segments)}
    if path_segments:
        path_needles.add(path_segments[-1])

    return any(needle and needle in body_lower for needle in path_needles)


def _body_without_requested_path(body_lower: str, path: str) -> str:
    path_lower = path.lower()
    stripped_path = path_lower.strip("/")
    spaced_path = " ".join(segment for segment in path_lower.split("/") if segment)
    path_segments = [segment for segment in path_lower.split("/") if segment]
    leaf_segment = path_segments[-1] if path_segments else ""
    leaf_phrase = leaf_segment.replace("-", " ").replace("_", " ")
    without_api_prefix = "/" + "/".join(path_segments[1:]) if path_segments[:1] == ["api"] else ""
    cleaned = body_lower
    for needle in (path_lower, stripped_path, spaced_path, without_api_prefix, leaf_segment, leaf_phrase):
        if needle:
            cleaned = cleaned.replace(needle, " ")
    return cleaned


def _probe_endpoint(
    base: str,
    path: str,
    label: str,
    stack: str,
    findings: list[Finding],
    scanner: BaseScanner,
    origin: str,
    inventory_evidence: dict[str, str] | None = None,
    *,
    trace_recorder: Any | None = None,
    config: Any | None = None,
) -> None:
    """Phase 1 burst + Phase 2 Retry-After check for one endpoint."""
    url = base + path
    codes: list[int] = []
    actions: list[TraceAction] = []
    found_429 = False
    retry_after: str | None = None
    lockout_at: int | None = None
    lockout_code_before: int | None = None
    lockout_code_after: int | None = None
    lockout_body: str = ""

    for i in range(_BURST_COUNT):
        if i > 0:
            _sleep_between_probes(config)
        code, headers, body = _post_full(url, origin)
        actions.append(_trace_action(i + 1, url, origin, code, headers, body))
        if code is None:
            _record_rate_limit_trace(
                trace_recorder,
                label=label,
                path=path,
                url=url,
                status=TraceStatus.INCONCLUSIVE,
                actions=actions,
                observed_behavior=f"Attempt {i + 1} did not receive an HTTP response.",
                verdict_reason=(
                    "The scanner could not classify rate limiting because the request timed "
                    "out or failed."
                ),
                recommendation=None,
            )
            # Connection error or timeout — silently skip; not enough signal to classify
            break

        if code == 429:
            found_429 = True
            retry_after = headers.get("retry-after") or headers.get("Retry-After")
            break

        body_lower = body.lower()
        if any(sig in body_lower for sig in _LOCKOUT_BODY_SIGNALS):
            lockout_at = i + 1
            lockout_code_before = codes[-1] if codes else None
            lockout_code_after = code
            lockout_body = body[:200]
            break

        if codes and code != codes[0]:
            lockout_at = i + 1
            lockout_code_before = codes[0]
            lockout_code_after = code
            lockout_body = body[:200]
            break

        codes.append(code)

    if found_429:
        if not retry_after:
            finding = _finding_c(scanner, url, path, label, stack, inventory_evidence)
            findings.append(finding)
            _record_rate_limit_trace(
                trace_recorder,
                label=label,
                path=path,
                url=url,
                status=TraceStatus.FAILED,
                actions=actions,
                observed_behavior=f"Received HTTP 429 on attempt {len(actions)} without Retry-After.",
                verdict_reason=(
                    "The endpoint throttled repeated attempts but did not tell clients when to retry."
                ),
                recommendation=_REMEDIATION_C,
                finding_id=finding.id,
            )
        else:
            _record_rate_limit_trace(
                trace_recorder,
                label=label,
                path=path,
                url=url,
                status=TraceStatus.PASSED,
                actions=actions,
                observed_behavior=f"Received HTTP 429 with Retry-After on attempt {len(actions)}.",
                verdict_reason=(
                    "The endpoint throttled repeated attempts and included Retry-After guidance."
                ),
                recommendation=None,
            )
        return

    if lockout_at is not None:
        finding = _finding_b(
            scanner, url, path, label, stack,
            lockout_at, lockout_code_before or 0, lockout_code_after or 0, lockout_body,
            inventory_evidence,
        )
        findings.append(finding)
        _record_rate_limit_trace(
            trace_recorder,
            label=label,
            path=path,
            url=url,
            status=TraceStatus.FAILED,
            actions=actions,
            observed_behavior=(
                f"Attempt {lockout_at} changed from HTTP {lockout_code_before or 0} "
                f"to HTTP {lockout_code_after or 0}, which looks like account lockout."
            ),
            verdict_reason="The endpoint appears to lock accounts instead of throttling attackers.",
            recommendation=_REMEDIATION_B.format(label=label),
            finding_id=finding.id,
        )
        return

    if len(codes) >= _BURST_COUNT and not all(c == 403 for c in codes):
        finding = _finding_a(scanner, url, path, label, stack, codes, inventory_evidence)
        findings.append(finding)
        _record_rate_limit_trace(
            trace_recorder,
            label=label,
            path=path,
            url=url,
            status=TraceStatus.FAILED,
            actions=actions,
            observed_behavior=(
                f"Sent {len(codes)} consecutive failed attempts and never received HTTP 429."
            ),
            verdict_reason="The endpoint allowed the full burst without slowing repeated attempts.",
            recommendation=_REMEDIATION_A.format(label=label),
            finding_id=finding.id,
        )
        return

    if actions:
        _record_rate_limit_trace(
            trace_recorder,
            label=label,
            path=path,
            url=url,
            status=TraceStatus.INCONCLUSIVE,
            actions=actions,
            observed_behavior="The endpoint did not provide enough signal to classify rate limiting.",
            verdict_reason=(
                "The scanner avoids reporting a rate-limit finding when responses are uniformly "
                "forbidden or ambiguous."
            ),
            recommendation=None,
        )


def _record_skipped_auth_group(
    trace_recorder: Any | None,
    label: str,
    variants: list[str],
) -> None:
    if trace_recorder is None:
        return

    trace_recorder.record(
        scanner="rate_limit_check",
        check_name=f"{label} burst rate limit",
        check_family="Rate Limiting",
        target=", ".join(f"POST {path}" for path in variants),
        status=TraceStatus.SKIPPED,
        security_expectation="Auth-sensitive endpoints should throttle repeated failed attempts.",
        common_exploit="Credential stuffing and brute-force login burst",
        observed_behavior="No active endpoint was found for this auth route group.",
        verdict_reason=(
            "The scanner skipped the burst because route discovery did not prove that this endpoint exists."
        ),
        recommendation=None,
        metadata={"candidate_paths": variants},
    )


def _record_rate_limit_trace(
    trace_recorder: Any | None,
    *,
    label: str,
    path: str,
    url: str,
    status: TraceStatus,
    actions: list[TraceAction],
    observed_behavior: str,
    verdict_reason: str,
    recommendation: str | None,
    finding_id: str | None = None,
) -> None:
    if trace_recorder is None:
        return

    trace_recorder.record(
        scanner="rate_limit_check",
        check_name=f"{label} burst rate limit",
        check_family="Rate Limiting",
        target=f"POST {path}",
        target_url=url,
        status=status,
        security_expectation=(
            "Repeated failed auth attempts should receive HTTP 429 with Retry-After by attempt 6."
        ),
        common_exploit="Credential stuffing and brute-force login burst",
        actions=actions,
        observed_behavior=observed_behavior,
        verdict_reason=verdict_reason,
        recommendation=recommendation,
        finding_id=finding_id,
        metadata={"attempts": len(actions)},
    )


def _trace_action(
    attempt: int,
    url: str,
    origin: str,
    code: int | None,
    headers: dict,
    body: str,
) -> TraceAction:
    return TraceAction(
        label=f"burst attempt {attempt}",
        request={
            "method": "POST",
            "url": url,
            "headers": {
                "content-type": "application/json",
                "origin": origin,
            },
            "json": _probe_payload(),
        },
        response={
            "status": code,
            "headers": headers,
            "json": _json_or_excerpt(body),
        },
    )


def _probe_payload() -> dict[str, Any]:
    return json.loads(_PROBE_BODY.decode("utf-8"))


def _json_or_excerpt(body: str) -> Any:
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return {"body_excerpt": body[:500]}


def _sleep_between_probes(config: Any | None) -> None:
    timing = getattr(config, "scan_timing", None)
    delay_ms = getattr(timing, "between_active_probes_ms", 0)
    if isinstance(delay_ms, bool) or not isinstance(delay_ms, (int, float)):
        return
    if delay_ms > 0:
        time.sleep(delay_ms / 1000)


def _post_once(url: str, origin: str) -> int | None:
    try:
        req = urllib.request.Request(
            url, data=_PROBE_BODY, method="POST",
            headers={"Content-Type": "application/json", "Origin": origin},
        )
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def _post_full(url: str, origin: str) -> tuple[int | None, dict, str]:
    try:
        req = urllib.request.Request(
            url, data=_PROBE_BODY, method="POST",
            headers={"Content-Type": "application/json", "Origin": origin},
        )
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        headers = {k.lower(): v for k, v in (e.headers or {}).items()}
        return e.code, headers, body
    except Exception:
        return None, {}, ""


def _finding_a(
    scanner: BaseScanner, url: str, path: str,
    label: str, stack: str, codes: list[int],
    inventory_evidence: dict[str, str] | None = None,
) -> Finding:
    desc = (
        f"{label} endpoint has no rate limiting — "
        f"{len(codes)} consecutive attempts all returned {codes[0]} with no 429 response. "
        "An attacker can make unlimited attempts without being slowed down, "
        "enabling automated credential attacks."
    )
    return scanner.new_finding(
        scanner=scanner.name,
        severity=Severity.MEDIUM,
        title=f"No rate limiting on {label} endpoint ({path})",
        description=desc,
        evidence={
            "check_group": "Rate Limiting",
            "check_name": "Burst probe",
            "evidence_type": "request_replay",
            "endpoint": url,
            "label": label,
            "attempts_sent": len(codes),
            "response_codes_seen": codes,
            "expected_behavior": "Endpoint should return 429 by attempt 6 with a Retry-After header",
            **(inventory_evidence or {}),
        },
        llm_prompt=scanner.build_llm_prompt(
            title=f"No rate limiting on {label} endpoint",
            severity=Severity.MEDIUM,
            scanner=scanner.name,
            page=url,
            category=scanner.category,
            description=desc,
            evidence_summary=f"{len(codes)} attempts to {url} — all returned {codes[0]}, no 429.",
            stack=stack,
        ),
        remediation=_REMEDIATION_A.format(label=label),
        category=scanner.category,
        page=url,
    )


def _finding_b(
    scanner: BaseScanner, url: str, path: str, label: str, stack: str,
    lockout_at: int, code_before: int, code_after: int, body_excerpt: str,
    inventory_evidence: dict[str, str] | None = None,
) -> Finding:
    desc = (
        f"{label} endpoint locks accounts after {lockout_at} failed attempts "
        f"(response changed from {code_before} to {code_after}). "
        "An attacker only needs a valid email address — no password required — to permanently "
        "lock out any user. The locked account owner must then go through manual recovery: "
        "opening an IT support ticket, waiting for a timed reset, or contacting the service. "
        "The attacker pays nothing; the victim pays with lost access. "
        "This is a denial-of-service vector disguised as a security feature."
    )
    return scanner.new_finding(
        scanner=scanner.name,
        severity=Severity.LOW,
        title=f"Account lockout on {label} endpoint — DoS risk ({path})",
        description=desc,
        evidence={
            "check_group": "Rate Limiting",
            "check_name": "Lockout detection",
            "evidence_type": "request_replay",
            "endpoint": url,
            "label": label,
            "lockout_detected_at_attempt": lockout_at,
            "code_before": code_before,
            "code_after": code_after,
            "body_excerpt": body_excerpt,
            "expected_behavior": "Endpoint should return 429 + Retry-After, not lock the account",
            **(inventory_evidence or {}),
        },
        llm_prompt=scanner.build_llm_prompt(
            title=f"Account lockout on {label} endpoint — DoS risk",
            severity=Severity.LOW,
            scanner=scanner.name,
            page=url,
            category=scanner.category,
            description=desc,
            evidence_summary=(
                f"Attempt {lockout_at} on {url}: status changed {code_before} → {code_after} "
                f"(lockout triggered). "
                "This is a DoS vector: an attacker only needs a target's email address to permanently "
                "lock their account — no password required. The victim must open an IT ticket or wait "
                "for a manual reset to regain access. "
                "Fix: replace lockout with 429 + Retry-After progressive throttling keyed on "
                "(IP + email). Never lock the account — throttle the attacker instead."
            ),
            stack=stack,
        ),
        remediation=_REMEDIATION_B.format(label=label),
        category=scanner.category,
        page=url,
    )


def _finding_c(
    scanner: BaseScanner, url: str, path: str, label: str, stack: str,
    inventory_evidence: dict[str, str] | None = None,
) -> Finding:
    desc = (
        f"{label} endpoint returns 429 but does not include a Retry-After header. "
        "HTTP clients, mobile apps, and retry libraries use this header to know when to retry. "
        "Without it they either retry immediately (defeating the rate limit) or back off arbitrarily."
    )
    return scanner.new_finding(
        scanner=scanner.name,
        severity=Severity.INFO,
        title=f"429 response missing Retry-After header on {label} endpoint ({path})",
        description=desc,
        evidence={
            "check_group": "Rate Limiting",
            "check_name": "Retry-After header",
            "evidence_type": "response_analysis",
            "endpoint": url,
            "label": label,
            "response_code": 429,
            "expected_behavior": "429 response must include Retry-After: <seconds>",
            **(inventory_evidence or {}),
        },
        llm_prompt=scanner.build_llm_prompt(
            title=f"429 response missing Retry-After header on {label} endpoint",
            severity=Severity.INFO,
            scanner=scanner.name,
            page=url,
            category=scanner.category,
            description=desc,
            evidence_summary=f"429 received on {url} but no Retry-After header in response.",
            stack=stack,
        ),
        remediation=_REMEDIATION_C,
        category=scanner.category,
        page=url,
    )


_REMEDIATION_A = (
    "**What to fix:** {label} endpoint has no rate limiting — an attacker can "
    "make unlimited attempts without being slowed down.\n\n"
    "**How to fix (Next.js + Upstash):**\n"
    "Install: npm install @upstash/ratelimit @upstash/redis\n\n"
    "```js\n"
    'import {{ Ratelimit }} from "@upstash/ratelimit";\n'
    'import {{ Redis }} from "@upstash/redis";\n\n'
    "const ratelimit = new Ratelimit({{\n"
    '  redis: Redis.fromEnv(),\n'
    '  limiter: Ratelimit.slidingWindow(10, "60 s"),\n'
    "  analytics: true,\n"
    "}});\n\n"
    "export async function POST(req) {{\n"
    '  const ip = req.headers.get("x-forwarded-for") ?? "anonymous";\n'
    "  const email = (await req.json()).email ?? \"\";\n"
    "  const key = `rl:login:${{ip}}:${{email}}`;\n"
    "  const {{ success, reset }} = await ratelimit.limit(key);\n"
    "  if (!success) {{\n"
    "    return Response.json(\n"
    '      {{ error: "Too many attempts. Try again later." }},\n'
    "      {{ status: 429, headers: {{ \"Retry-After\": String(Math.ceil((reset - Date.now()) / 1000)) }} }}\n"
    "    );\n"
    "  }}\n"
    "  // ... rest of handler\n"
    "}}\n"
    "```\n\n"
    "**Alternative (rate-limiter-flexible, no external service):**\n"
    "Install: npm install rate-limiter-flexible\n\n"
    "```js\n"
    'import {{ RateLimiterMemory }} from "rate-limiter-flexible";\n'
    "const limiter = new RateLimiterMemory({{ points: 10, duration: 60 }});\n\n"
    "const key = `${{ip}}_${{email}}`;\n"
    "try {{ await limiter.consume(key); }}\n"
    "catch {{ return Response.json({{ error: \"Too many attempts.\" }},\n"
    '        {{ status: 429, headers: {{ "Retry-After": "60" }} }}); }}\n'
    "```\n\n"
    "**For Supabase:** Enable Auth → Rate Limits in your Supabase project "
    "dashboard. Set \"Email logins per hour\" to a value ≤ 10.\n\n"
    "**Verify the fix:** Re-run rate_limit_check — the 6th attempt must return 429."
)

_REMEDIATION_B = (
    "**What to fix:** {label} endpoint locks accounts after failed attempts. "
    "A locked account requires manual recovery — the victim must open an IT support ticket "
    "or wait for a timed reset. An attacker only needs a valid email address to trigger this; "
    "no password required. They lock you out; you pay the recovery cost.\n\n"
    "**How to fix:** Remove the lockout. Replace it with 429 + Retry-After progressive throttling "
    "keyed on (IP + email) together:\n\n"
    "```js\n"
    "// Next.js route handler (app router)\n"
    "import {{ RateLimiterMemory }} from 'rate-limiter-flexible';\n\n"
    "const limiter = new RateLimiterMemory({{\n"
    "  points: 5,      // allow 5 attempts\n"
    "  duration: 60,   // per 60-second window\n"
    "}});\n\n"
    "export async function POST(req) {{\n"
    "  const {{ email }} = await req.json();\n"
    '  const ip = req.headers.get("x-forwarded-for") ?? "anon";\n'
    "  const key = `${{ip}}:${{email}}`;\n\n"
    "  try {{\n"
    "    await limiter.consume(key);\n"
    "  }} catch (e) {{\n"
    "    const retryAfter = Math.ceil(e.msBeforeNextReset / 1000);\n"
    "    return Response.json(\n"
    '      {{ error: "Too many attempts. Try again later." }},\n'
    '      {{ status: 429, headers: {{ "Retry-After": String(retryAfter) }} }}\n'
    "    );\n"
    "  }}\n\n"
    "  // ... authenticate normally, return 401 on wrong password\n"
    "  // NEVER return 403/423/locked — always 401 until the rate limit kicks in\n"
    "}}\n"
    "```\n\n"
    "**Progressive throttling tiers (optional, for high-value endpoints):**\n"
    "- Attempts 1–5:   allow (normal 401)\n"
    "- Attempts 6–20:  return 429, Retry-After: 60\n"
    "- Attempts 21–50: return 429, Retry-After: 300\n"
    "- Attempts 51+:   return 429, Retry-After: 3600\n\n"
    "**Key rule:** Key on (IP + target email) together. Not email alone — that lets the attacker "
    "lock out real users. Not IP alone — trivially bypassed with proxies.\n\n"
    "**Verify the fix:** Re-run rate_limit_check — the lockout finding must be gone "
    "and a 429 must appear by attempt 6."
)

_REMEDIATION_C = (
    "**What to fix:** The 429 response does not include a Retry-After header. "
    "HTTP clients, mobile apps, and retry libraries use this header to know "
    "when to try again. Without it they either hammer immediately (defeating "
    "the rate limit) or back off arbitrarily.\n\n"
    "**How to fix:** Add the header to every 429 response:\n"
    "  Retry-After: 60   (seconds until the window resets)\n\n"
    "In Next.js:\n"
    '  return Response.json({ error: "Too many attempts." },\n'
    '    { status: 429, headers: { "Retry-After": "60" } });\n\n'
    "**Verify the fix:** Re-run rate_limit_check — INFO finding must be gone."
)
