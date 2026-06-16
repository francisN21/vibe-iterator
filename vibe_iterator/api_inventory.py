"""API intelligence configuration and mode resolution."""

from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from vibe_iterator.evidence.trace import TraceAction, TraceRecorder, TraceStatus

_MODES = {"auto", "safe", "aggressive", "off"}
_ID_SEGMENT_RE = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)
_API_PREFIXES = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/rpc/")
_BUILTIN_ROUTES = (
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/signup",
    "/api/auth/forgot-password",
    "/api/users",
    "/api/admin/users",
    "/api/settings",
    "/api/billing",
    "/graphql",
)
_METHOD_MATRIX = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_AUTH_HEADER_NAMES = {"authorization", "cookie", "x-api-key"}
_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_SENSITIVE_PARAM_NAMES = {"role", "admin", "isadmin", "permissions", "tenant_id", "org_id", "user_id"}
_HIDDEN_PARAM_CANDIDATES = (
    "role",
    "admin",
    "isAdmin",
    "permissions",
    "tenant_id",
    "org_id",
    "user_id",
    "include",
    "expand",
    "fields",
    "select",
    "debug",
    "trace",
    "verbose",
    "next",
    "return_to",
    "redirect",
    "url",
    "callback_url",
    "path",
    "file",
    "filename",
)
_RISK_KEYWORDS = {
    "graphql": ("graphql",),
    "upload": ("upload", "uploads"),
    "webhook": ("webhook", "webhooks"),
    "admin": ("admin",),
    "redirect": ("redirect", "return", "next", "callback"),
    "file": ("file", "files", "filename", "path", "download"),
    "ssrf": ("url", "uri", "endpoint", "host", "callback", "webhook"),
}
_ABUSE_AUTH_CONTEXT_TOKENS = {"account", "auth", "email", "session", "sessions", "user", "users"}
_ABUSE_AUTH_TOKENS = {"auth", "login", "logout"}
_ABUSE_SIGNUP_TOKENS = {"createaccount", "createuser", "register", "signup"}
_ABUSE_CONTACT_TOKENS = {"contact", "support"}
_ABUSE_LEAD_TOKENS = {
    "contact",
    "demo",
    "lead",
    "leads",
    "newsletter",
    "quote",
    "support",
    "waitlist",
}
_ABUSE_PASSWORD_RESET_TOKENS = {"forgot", "passwordreset", "reset"}
_ABUSE_MAGIC_LINK_TOKENS = {"magic", "magiclink", "otp"}
_ABUSE_VERIFICATION_TOKENS = {"resend", "verification", "verify"}
_AUTHZ_PARAM_NAMES = {"role", "admin", "isadmin", "permissions", "tenant_id", "org_id", "user_id"}
_AUTHZ_ENDPOINT_TOKENS = {
    "account",
    "admin",
    "auth",
    "member",
    "members",
    "me",
    "org",
    "organization",
    "organizations",
    "profile",
    "tenant",
    "user",
    "users",
}
_REDIRECT_PARAM_NAMES = {"next", "return_to", "redirect", "callback_url"}
_REDIRECT_ENDPOINT_TOKENS = {
    "auth",
    "callback",
    "login",
    "logout",
    "oauth",
    "redirect",
    "return",
    "signin",
    "signout",
}
_URL_PARAM_NAMES = {"url", "callback_url"}
_URL_ENDPOINT_TOKENS = {
    "callback",
    "fetch",
    "import",
    "proxy",
    "remote",
    "scrape",
    "url",
    "webhook",
    "webhooks",
}
_FILE_PARAM_NAMES = {"path", "file", "filename"}
_FILE_ENDPOINT_TOKENS = {
    "download",
    "export",
    "file",
    "files",
    "filename",
    "import",
    "path",
    "upload",
    "uploads",
}
_GENERIC_API_PARAM_NAMES = {"include", "expand", "fields", "select", "debug", "trace", "verbose"}
_GENERIC_ENDPOINT_TOKENS = {
    "debug",
    "export",
    "feed",
    "feeds",
    "list",
    "logs",
    "metrics",
    "report",
    "reports",
    "search",
    "trace",
}


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler)


@dataclass
class ApiIntelligenceConfig:
    mode: str = "auto"
    max_route_candidates: int = 200
    max_methods_per_route: int = 6
    max_hidden_params_per_endpoint: int = 20
    request_timeout_seconds: int = 3
    total_timeout_seconds: int = 45
    route_wordlist: str = "builtin"
    param_wordlist: str = "builtin"

    def __post_init__(self) -> None:
        if self.mode not in _MODES:
            raise ValueError(f"api_intelligence.mode must be one of {sorted(_MODES)}")


@dataclass(frozen=True)
class ApiParameter:
    name: str
    location: str
    observed_values: list[str] = field(default_factory=list)
    source: str = "observed"
    confidence: str = "confirmed"
    sensitive_hint: bool = False


@dataclass(frozen=True)
class ApiEndpoint:
    method: str
    url: str
    origin: str
    path: str
    normalized_path: str
    status_codes: list[int] = field(default_factory=list)
    content_types: list[str] = field(default_factory=list)
    request_content_types: list[str] = field(default_factory=list)
    auth_observed: bool = False
    response_auth_required_hint: bool = False
    parameters: list[ApiParameter] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    risk_tags: list[str] = field(default_factory=list)
    confidence: str = "confirmed"


@dataclass(frozen=True)
class ApiInventory:
    generated_at: str
    mode: str
    resolved_mode: str
    target: str
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def resolve_mode(target: str, config: ApiIntelligenceConfig) -> str:
    if config.mode != "auto":
        return config.mode

    host = (urlparse(target).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        return "aggressive"

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private:
            return "aggressive"
    except ValueError:
        pass

    return "safe"


def build_inventory_from_network(
    network: Any,
    target: str,
    mode: str,
    resolved_mode: str,
) -> ApiInventory:
    endpoints_by_key: dict[tuple[str, str, str], ApiEndpoint] = {}

    get_requests = getattr(network, "get_requests", None)
    requests = get_requests() if callable(get_requests) else []
    for req in requests:
        endpoint = endpoint_from_request(req, target)
        if endpoint is None:
            continue

        key = (endpoint.origin, endpoint.method, endpoint.normalized_path)
        if key in endpoints_by_key:
            endpoints_by_key[key] = merge_endpoints(endpoints_by_key[key], endpoint)
        else:
            endpoints_by_key[key] = endpoint

    endpoints = sorted(endpoints_by_key.values(), key=lambda endpoint: (endpoint.normalized_path, endpoint.method))
    return ApiInventory(
        generated_at=datetime.now(UTC).isoformat(),
        mode=mode,
        resolved_mode=resolved_mode,
        target=target,
        endpoints=endpoints,
        summary=_inventory_summary(endpoints),
        warnings=aggressive_warnings(resolved_mode),
    )


def build_api_inventory(
    network: Any,
    target: str,
    config: ApiIntelligenceConfig,
    trace_recorder: TraceRecorder | None = None,
) -> ApiInventory:
    resolved = resolve_mode(target, config)
    _record_mode_resolution(trace_recorder, target, config.mode, resolved)
    inventory = build_inventory_from_network(
        network,
        target=target,
        mode=config.mode,
        resolved_mode=resolved,
    )
    inventory = infer_hidden_parameters(inventory, config.max_hidden_params_per_endpoint)
    return expand_aggressive_inventory(inventory, config, trace_recorder=trace_recorder)


def expand_aggressive_inventory(
    inventory: ApiInventory,
    config: ApiIntelligenceConfig,
    trace_recorder: TraceRecorder | None = None,
) -> ApiInventory:
    if inventory.resolved_mode != "aggressive":
        return inventory

    origin = _origin_for_target(inventory.target)
    endpoints_by_key: dict[tuple[str, str, str], ApiEndpoint] = {
        (endpoint.origin, endpoint.method, endpoint.normalized_path): endpoint
        for endpoint in inventory.endpoints
    }
    max_routes = max(0, config.max_route_candidates)
    max_methods = max(0, config.max_methods_per_route)
    deadline = time.monotonic() + max(0.0, float(config.total_timeout_seconds))

    for route in _candidate_routes(inventory.endpoints)[:max_routes]:
        if time.monotonic() >= deadline:
            break
        url = inventory.target.rstrip("/") + route
        for method in _METHOD_MATRIX[:max_methods]:
            remaining_seconds = deadline - time.monotonic()
            if remaining_seconds <= 0:
                break
            probe_timeout = min(float(config.request_timeout_seconds), remaining_seconds)
            probe_result = _probe_endpoint(url, method, origin, probe_timeout)
            if probe_result is None:
                _record_inventory_probe(
                    trace_recorder,
                    route,
                    method,
                    url,
                    TraceStatus.INCONCLUSIVE,
                    "No response was received before timeout.",
                    "The candidate was not added to inventory.",
                    None,
                )
                continue

            status, headers = probe_result
            if status in {404, 405, 501}:
                _record_inventory_probe(
                    trace_recorder,
                    route,
                    method,
                    url,
                    TraceStatus.SKIPPED,
                    f"Received HTTP {status}.",
                    "The candidate was rejected because the route or method was not available.",
                    status,
                )
                continue

            endpoint = endpoint_from_probe(url, route, method, status, headers)
            key = (endpoint.origin, endpoint.method, endpoint.normalized_path)
            if key in endpoints_by_key:
                endpoints_by_key[key] = merge_endpoints(endpoints_by_key[key], endpoint)
            else:
                endpoints_by_key[key] = endpoint
            _record_inventory_probe(
                trace_recorder,
                route,
                method,
                url,
                TraceStatus.PASSED,
                f"Received HTTP {status} with content type {headers.get('content-type', '')}.",
                "The candidate produced endpoint evidence and was accepted into inventory.",
                status,
            )

    endpoints = sorted(endpoints_by_key.values(), key=lambda endpoint: (endpoint.normalized_path, endpoint.method))
    return replace(
        inventory,
        endpoints=endpoints,
        summary=_inventory_summary(endpoints),
        warnings=aggressive_warnings(inventory.resolved_mode),
    )


def _record_mode_resolution(
    trace_recorder: TraceRecorder | None,
    target: str,
    configured_mode: str,
    resolved_mode: str,
) -> None:
    if trace_recorder is None:
        return

    trace_recorder.record(
        scanner="api_intelligence",
        check_name="API Intelligence mode resolution",
        check_family="API Inventory",
        target=target,
        status=TraceStatus.PASSED if resolved_mode != "off" else TraceStatus.SKIPPED,
        security_expectation="API discovery mode should match target risk and user configuration.",
        common_exploit="API attack surface discovery",
        observed_behavior=f"Configured mode {configured_mode} resolved to {resolved_mode}.",
        verdict_reason=(
            "Public targets use safer discovery while local/private targets may use aggressive discovery."
            if resolved_mode != "off"
            else "API Intelligence was disabled by configuration."
        ),
        metadata={"configured_mode": configured_mode, "resolved_mode": resolved_mode},
    )


def _record_inventory_probe(
    trace_recorder: TraceRecorder | None,
    route: str,
    method: str,
    url: str,
    status: TraceStatus,
    observed_behavior: str,
    verdict_reason: str,
    response_status: int | None,
) -> None:
    if trace_recorder is None:
        return

    action = TraceAction(
        label="route candidate probe",
        request={"method": method, "url": url},
        response={"status": response_status} if response_status is not None else None,
    )
    trace_recorder.record(
        scanner="api_intelligence",
        check_name="Aggressive route candidate probe",
        check_family="API Inventory",
        target=f"{method} {route}",
        target_url=url,
        status=status,
        security_expectation="Only real endpoints should be fed into active scanners.",
        common_exploit="Route brute-force API surface discovery",
        actions=[action],
        observed_behavior=observed_behavior,
        verdict_reason=verdict_reason,
    )


def aggressive_warnings(resolved_mode: str) -> list[str]:
    if resolved_mode == "aggressive":
        return ["Aggressive API intelligence may send additional probing requests."]
    return []


def endpoint_from_request(req: Any, target: str) -> ApiEndpoint | None:
    url = getattr(req, "url", "")
    if not isinstance(url, str):
        return None

    parsed = urlparse(url)
    path = parsed.path or "/"
    if not _is_api_path(path):
        return None

    method = getattr(req, "method", "GET")
    method = method.upper() if isinstance(method, str) else "GET"
    headers = _dict_attr(req, "headers")
    response_headers = _dict_attr(req, "response_headers")
    parameters = _extract_parameters(req)

    status_codes = []
    status_code = getattr(req, "status_code", None)
    if isinstance(status_code, int):
        status_codes.append(status_code)

    content_types = []
    response_content_type = _content_type(response_headers)
    if response_content_type:
        content_types.append(response_content_type)

    request_content_types = []
    request_content_type = _content_type(headers)
    if request_content_type:
        request_content_types.append(request_content_type)

    auth_observed = any(name.lower() in _AUTH_HEADER_NAMES for name in headers)
    risk_tags = _risk_tags(path, method, parameters)

    return ApiEndpoint(
        method=method,
        url=url,
        origin=_origin_for_target(url),
        path=path,
        normalized_path=_normalize_path(path),
        status_codes=status_codes,
        content_types=content_types,
        request_content_types=request_content_types,
        auth_observed=auth_observed,
        response_auth_required_hint=bool(status_codes and status_codes[0] in {401, 403}),
        parameters=parameters,
        sources=[f"network:{url}"],
        risk_tags=risk_tags,
        confidence="confirmed",
    )


def endpoint_from_probe(
    url: str,
    route: str,
    method: str,
    status: int,
    headers: dict[str, Any],
) -> ApiEndpoint:
    content_types = []
    content_type = _content_type(headers)
    if content_type:
        content_types.append(content_type)

    method = method.upper()
    return ApiEndpoint(
        method=method,
        url=url,
        origin=_origin_for_target(url),
        path=route,
        normalized_path=_normalize_path(route),
        status_codes=[status],
        content_types=content_types,
        response_auth_required_hint=status in {401, 403},
        parameters=[],
        sources=[f"probe:{method} {url}"],
        risk_tags=_risk_tags(route, method, []),
        confidence="confirmed",
    )


def merge_endpoints(existing: ApiEndpoint, incoming: ApiEndpoint) -> ApiEndpoint:
    parameters = _merge_parameters(existing.parameters, incoming.parameters)
    risk_tags = _unique_sorted([*existing.risk_tags, *incoming.risk_tags])

    return ApiEndpoint(
        method=existing.method,
        url=existing.url,
        origin=existing.origin,
        path=existing.path,
        normalized_path=existing.normalized_path,
        status_codes=_unique_sorted_int([*existing.status_codes, *incoming.status_codes]),
        content_types=_unique_preserve([*existing.content_types, *incoming.content_types]),
        request_content_types=_unique_preserve([*existing.request_content_types, *incoming.request_content_types]),
        auth_observed=existing.auth_observed or incoming.auth_observed,
        response_auth_required_hint=existing.response_auth_required_hint or incoming.response_auth_required_hint,
        parameters=parameters,
        sources=_unique_preserve([*existing.sources, *incoming.sources]),
        risk_tags=risk_tags,
        confidence=existing.confidence,
    )


def infer_hidden_parameters(
    inventory: ApiInventory,
    max_hidden_params_per_endpoint: int = 20,
) -> ApiInventory:
    candidate_names = _hidden_parameter_candidates(inventory.endpoints)
    observed_names = {parameter.name.lower() for endpoint in inventory.endpoints for parameter in endpoint.parameters}
    updated_endpoints = []
    max_candidates = max(0, max_hidden_params_per_endpoint)

    for endpoint in inventory.endpoints:
        location = "body" if endpoint.method.upper() in _STATE_METHODS else "query"
        existing = {(parameter.location, parameter.name.lower()) for parameter in endpoint.parameters}
        existing_names = {parameter.name.lower() for parameter in endpoint.parameters}
        inferred_parameters = []

        for name in candidate_names:
            if len(inferred_parameters) >= max_candidates:
                break
            normalized_name = name.lower()
            if normalized_name in existing_names or (location, normalized_name) in existing:
                continue
            if not _candidate_matches_endpoint(name, endpoint, observed_names):
                continue

            inferred_parameters.append(
                ApiParameter(
                    name=name,
                    location=location,
                    observed_values=[],
                    source="inferred",
                    confidence="needs_review",
                    sensitive_hint=name.lower() in _SENSITIVE_PARAM_NAMES,
                )
            )
            existing.add((location, normalized_name))
            existing_names.add(normalized_name)

        updated_endpoints.append(replace(endpoint, parameters=[*endpoint.parameters, *inferred_parameters]))

    return replace(inventory, endpoints=updated_endpoints, summary=_inventory_summary(updated_endpoints))


def parameter_to_dict(parameter: ApiParameter) -> dict[str, Any]:
    return {
        "name": parameter.name,
        "location": parameter.location,
        "observed_values": list(parameter.observed_values),
        "source": parameter.source,
        "confidence": parameter.confidence,
        "sensitive_hint": parameter.sensitive_hint,
    }


def parameter_from_dict(data: dict[str, Any]) -> ApiParameter:
    observed_values = data.get("observed_values", [])
    if isinstance(observed_values, list):
        values = [str(value) for value in observed_values]
    elif observed_values is None:
        values = []
    else:
        values = [str(observed_values)]

    return ApiParameter(
        name=str(data.get("name", "")),
        location=str(data.get("location", "")),
        observed_values=values,
        source=str(data.get("source", "observed")),
        confidence=str(data.get("confidence", "confirmed")),
        sensitive_hint=_as_bool(data.get("sensitive_hint", False)),
    )


def endpoint_to_dict(endpoint: ApiEndpoint) -> dict[str, Any]:
    return {
        "method": endpoint.method,
        "url": endpoint.url,
        "origin": endpoint.origin,
        "path": endpoint.path,
        "normalized_path": endpoint.normalized_path,
        "status_codes": list(endpoint.status_codes),
        "content_types": list(endpoint.content_types),
        "request_content_types": list(endpoint.request_content_types),
        "auth_observed": endpoint.auth_observed,
        "response_auth_required_hint": endpoint.response_auth_required_hint,
        "parameters": [parameter_to_dict(parameter) for parameter in endpoint.parameters],
        "sources": list(endpoint.sources),
        "risk_tags": list(endpoint.risk_tags),
        "confidence": endpoint.confidence,
    }


def endpoint_from_dict(data: dict[str, Any]) -> ApiEndpoint:
    path = str(data.get("path", ""))
    return ApiEndpoint(
        method=str(data.get("method", "GET")),
        url=str(data.get("url", "")),
        origin=str(data.get("origin", "")),
        path=path,
        normalized_path=str(data.get("normalized_path", path)),
        status_codes=_status_codes_from_dict(data.get("status_codes", [])),
        content_types=_string_list(data.get("content_types", [])),
        request_content_types=_string_list(data.get("request_content_types", [])),
        auth_observed=_as_bool(data.get("auth_observed", False)),
        response_auth_required_hint=_as_bool(data.get("response_auth_required_hint", False)),
        parameters=[parameter_from_dict(parameter) for parameter in data.get("parameters", [])],
        sources=_string_list(data.get("sources", [])),
        risk_tags=_string_list(data.get("risk_tags", [])),
        confidence=str(data.get("confidence", "confirmed")),
    )


def inventory_to_dict(inventory: ApiInventory) -> dict[str, Any]:
    return {
        "generated_at": inventory.generated_at,
        "mode": inventory.mode,
        "resolved_mode": inventory.resolved_mode,
        "target": inventory.target,
        "endpoints": [endpoint_to_dict(endpoint) for endpoint in inventory.endpoints],
        "summary": dict(inventory.summary),
        "warnings": list(inventory.warnings),
    }


def inventory_from_dict(data: dict[str, Any] | None) -> ApiInventory | None:
    if data is None:
        return None

    return ApiInventory(
        generated_at=str(data.get("generated_at", "")),
        mode=str(data.get("mode", "")),
        resolved_mode=str(data.get("resolved_mode", "")),
        target=str(data.get("target", "")),
        endpoints=[endpoint_from_dict(endpoint) for endpoint in data.get("endpoints", [])],
        summary={str(key): int(value) for key, value in data.get("summary", {}).items()},
        warnings=_string_list(data.get("warnings", [])),
    )


def _candidate_routes(endpoints: list[ApiEndpoint]) -> list[str]:
    routes = []
    for endpoint in endpoints:
        if endpoint.path.startswith("/"):
            routes.append(endpoint.path)
        else:
            routes.append(f"/{endpoint.path}")
    routes.extend(_BUILTIN_ROUTES)
    return _unique_preserve(routes)


def _probe_endpoint(
    url: str,
    method: str,
    origin: str,
    timeout_seconds: int | float,
) -> tuple[int, dict[str, str]] | None:
    headers = {"Origin": origin} if origin else {}
    request = Request(url, headers=headers, method=method.upper())
    timeout = max(0.1, float(timeout_seconds))

    try:
        with _NO_REDIRECT_OPENER.open(request, timeout=timeout) as response:
            return response.status, _lower_headers(dict(response.headers.items()))
    except HTTPError as exc:
        return exc.code, _lower_headers(dict(exc.headers.items()))
    except (OSError, TimeoutError, URLError, ValueError):
        return None


def _origin_for_target(target: str) -> str:
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _normalize_path(path: str) -> str:
    normalized_segments = []
    for segment in path.split("/"):
        normalized_segments.append("{id}" if _ID_SEGMENT_RE.match(segment) else segment)
    return "/".join(normalized_segments)


def _is_api_path(path: str) -> bool:
    normalized = path.lower()
    return any(normalized == prefix.rstrip("/") or normalized.startswith(prefix) for prefix in _API_PREFIXES)


def _extract_parameters(req: Any) -> list[ApiParameter]:
    url = getattr(req, "url", "")
    parsed = urlparse(url if isinstance(url, str) else "")
    parameters: dict[tuple[str, str], ApiParameter] = {}

    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        _add_parameter(parameters, name, "query", value)

    headers = _dict_attr(req, "headers")
    post_data = getattr(req, "post_data", None)
    if not isinstance(post_data, str) or not post_data:
        return sorted(parameters.values(), key=lambda parameter: (parameter.location, parameter.name))

    content_type = _content_type(headers)
    if _is_json_body(content_type, post_data):
        try:
            body = json.loads(post_data)
        except json.JSONDecodeError:
            body = None
        if isinstance(body, dict):
            for name, value in body.items():
                _add_parameter(parameters, str(name), "body", _observed_value(value))
    elif content_type == "application/x-www-form-urlencoded":
        for name, value in parse_qsl(post_data, keep_blank_values=True):
            _add_parameter(parameters, name, "body", value)

    return sorted(parameters.values(), key=lambda parameter: (parameter.location, parameter.name))


def _risk_tags(path: str, method: str, parameters: list[ApiParameter]) -> list[str]:
    path_tokens = _risk_tokens_for_values([path])
    parameter_tokens = _risk_tokens_for_values([parameter.name for parameter in parameters])
    tokens = path_tokens | parameter_tokens
    tags = []
    if method in _STATE_METHODS:
        tags.append("state_changing")

    for tag, keywords in _RISK_KEYWORDS.items():
        if any(keyword in tokens for keyword in keywords):
            tags.append(tag)

    tags.extend(_abuse_risk_tags(path_tokens))
    return _unique_sorted(tags)


def _risk_tokens(path: str, parameter_names: list[str]) -> set[str]:
    return _risk_tokens_for_values([path, *parameter_names])


def _risk_tokens_for_values(values: list[str]) -> set[str]:
    tokens = set()
    for value in values:
        lowered = value.lower()
        segments = [segment for segment in lowered.split("/") if segment]
        for segment in segments:
            tokens.update(token for token in re.split(r"[^A-Za-z0-9]+", segment) if token)
            compact_segment = re.sub(r"[^A-Za-z0-9]+", "", segment)
            if compact_segment:
                tokens.add(compact_segment)
    return tokens


def _abuse_risk_tags(path_tokens: set[str]) -> list[str]:
    tags = []
    has_auth_context = bool(path_tokens & _ABUSE_AUTH_CONTEXT_TOKENS)
    has_signup = bool(path_tokens & _ABUSE_SIGNUP_TOKENS)
    has_contact = bool(path_tokens & _ABUSE_CONTACT_TOKENS)
    has_lead = bool(path_tokens & _ABUSE_LEAD_TOKENS)
    has_password_reset = bool(path_tokens & _ABUSE_PASSWORD_RESET_TOKENS)
    has_magic_link = bool(path_tokens & _ABUSE_MAGIC_LINK_TOKENS)
    has_verification = has_auth_context and bool(path_tokens & _ABUSE_VERIFICATION_TOKENS)

    if bool(path_tokens & _ABUSE_AUTH_TOKENS) or has_signup or has_password_reset or has_magic_link or has_verification:
        tags.append("auth")
    if has_signup:
        tags.append("signup")
    if has_contact:
        tags.append("contact")
    if has_lead:
        tags.append("lead")
    if has_password_reset:
        tags.append("password_reset")
    if has_magic_link:
        tags.append("magic_link")
    if has_verification:
        tags.append("verification")
    if has_signup or has_contact or has_lead or has_password_reset or has_magic_link or has_verification:
        tags.append("email_sending")

    return tags


def _hidden_parameter_candidates(endpoints: list[ApiEndpoint]) -> list[str]:
    names = []
    for endpoint in endpoints:
        names.extend(parameter.name for parameter in endpoint.parameters)
    names.extend(_HIDDEN_PARAM_CANDIDATES)
    return _unique_preserve_case_insensitive(names)


def _candidate_matches_endpoint(
    name: str,
    endpoint: ApiEndpoint,
    observed_names: set[str] | None = None,
) -> bool:
    normalized_name = name.lower()
    tokens = _risk_tokens(endpoint.path, [])
    tags = set(endpoint.risk_tags)
    is_state_changing = endpoint.method.upper() in _STATE_METHODS
    observed_names = observed_names or set()

    if normalized_name in _AUTHZ_PARAM_NAMES:
        return is_state_changing and (
            endpoint.auth_observed
            or "admin" in tags
            or bool(tokens & _AUTHZ_ENDPOINT_TOKENS)
        )

    if normalized_name in _REDIRECT_PARAM_NAMES:
        return "redirect" in tags or bool(tokens & _REDIRECT_ENDPOINT_TOKENS)

    if normalized_name in _URL_PARAM_NAMES:
        return bool({"ssrf", "webhook"} & tags) or bool(tokens & _URL_ENDPOINT_TOKENS)

    if normalized_name in _FILE_PARAM_NAMES:
        return bool({"file", "upload"} & tags) or bool(tokens & _FILE_ENDPOINT_TOKENS)

    if normalized_name in _GENERIC_API_PARAM_NAMES:
        return normalized_name in observed_names and bool(tokens & _GENERIC_ENDPOINT_TOKENS)

    return False


def _inventory_summary(endpoints: list[ApiEndpoint]) -> dict[str, int]:
    return {
        "endpoints": len(endpoints),
        "auth_observed": sum(1 for endpoint in endpoints if endpoint.auth_observed),
        "hidden_parameters": sum(
            1
            for endpoint in endpoints
            for parameter in endpoint.parameters
            if parameter.source not in {"observed", ""}
        ),
        "state_changing": sum(1 for endpoint in endpoints if "state_changing" in endpoint.risk_tags),
    }


def _merge_parameters(existing: list[ApiParameter], incoming: list[ApiParameter]) -> list[ApiParameter]:
    merged: dict[tuple[str, str], ApiParameter] = {(parameter.location, parameter.name): parameter for parameter in existing}
    for parameter in incoming:
        key = (parameter.location, parameter.name)
        if key not in merged:
            merged[key] = parameter
            continue

        current = merged[key]
        merged[key] = ApiParameter(
            name=current.name,
            location=current.location,
            observed_values=_unique_preserve([*current.observed_values, *parameter.observed_values]),
            source=current.source,
            confidence=current.confidence,
            sensitive_hint=current.sensitive_hint or parameter.sensitive_hint,
        )

    return sorted(merged.values(), key=lambda parameter: (parameter.location, parameter.name))


def _add_parameter(parameters: dict[tuple[str, str], ApiParameter], name: str, location: str, value: str) -> None:
    key = (location, name)
    sensitive_hint = name.lower() in _SENSITIVE_PARAM_NAMES
    if key in parameters:
        current = parameters[key]
        parameters[key] = ApiParameter(
            name=current.name,
            location=current.location,
            observed_values=_unique_preserve([*current.observed_values, value]),
            source=current.source,
            confidence=current.confidence,
            sensitive_hint=current.sensitive_hint or sensitive_hint,
        )
        return

    parameters[key] = ApiParameter(
        name=name,
        location=location,
        observed_values=[value] if value else [],
        source="observed",
        confidence="confirmed",
        sensitive_hint=sensitive_hint,
    )


def _dict_attr(value: Any, attr_name: str) -> dict[str, Any]:
    attr = getattr(value, attr_name, {})
    return attr if isinstance(attr, dict) else {}


def _content_type(headers: dict[str, Any]) -> str:
    for name, value in headers.items():
        if name.lower() == "content-type" and isinstance(value, str):
            return value.split(";", 1)[0].strip().lower()
    return ""


def _lower_headers(headers: dict[str, Any]) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in headers.items()}


def _is_json_body(content_type: str, post_data: str) -> bool:
    stripped = post_data.lstrip()
    return (
        content_type == "application/json"
        or content_type.endswith("+json")
        or (not content_type and stripped.startswith("{"))
    )


def _observed_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool | int | float):
        return str(value)
    return json.dumps(value, sort_keys=True)


def _unique_preserve(values: list[str]) -> list[str]:
    seen = set()
    unique = []
    for value in values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def _unique_preserve_case_insensitive(values: list[str]) -> list[str]:
    seen = set()
    unique = []
    for value in values:
        key = value.lower()
        if key not in seen:
            seen.add(key)
            unique.append(value)
    return unique


def _unique_sorted(values: list[str]) -> list[str]:
    return sorted(set(values))


def _unique_sorted_int(values: list[int]) -> list[int]:
    return sorted(set(values))


def _string_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value is None:
        return []
    return [str(value)]


def _status_codes_from_dict(value: Any) -> list[int]:
    status_codes = []
    for status_code in value if isinstance(value, list) else []:
        try:
            status_codes.append(int(status_code))
        except (TypeError, ValueError):
            continue
    return status_codes


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off", ""}:
            return False
        return False
    if value in {1, 1.0}:
        return True
    if value in {0, 0.0, None}:
        return False
    return False
