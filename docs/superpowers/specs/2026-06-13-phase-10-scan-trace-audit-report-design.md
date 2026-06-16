# Phase 10 Scan Trace Audit Report Design

## Goal

Phase 10 turns Vibe Iterator scan output into a full audit trail. A run should not only say which vulnerabilities were found. It should show every meaningful security experiment the tool performed:

- what page, endpoint, scanner, or API Intelligence discovery step ran
- what common exploit, probe, payload, replay, or browser action was attempted
- what request was sent, including method, URL, headers, body summary, and payload label
- what response came back, including status, headers, JSON body when available, and safe body excerpts
- what behavior was observed
- why the check passed, failed, skipped, errored, or stayed inconclusive
- what Vibe Iterator recommends doing, only when the behavior failed a security expectation

The end result should feel like: "We ran this known web/API security check against your app, this is how your app behaved, and this is what you should do if that behavior is unsafe."

## Product Outcomes

1. **Audit-grade reports**
   - Exported HTML reports include findings, passed checks, skipped checks, inconclusive checks, scanner errors, API inventory, and a detailed scan trace appendix.
   - Users can review not just the scary items, but also the checks the app passed.

2. **Trustworthy scanner reasoning**
   - Each trace entry explains the security expectation and the observed behavior.
   - Failed checks include remediation guidance.
   - Passed checks include a concise "why this passed" note without fix instructions.

3. **Slower, richer runtime capture**
   - Page crawl waits and scanner pacing are configurable.
   - Thorough mode waits long enough for client-side pages, network requests, lazy-loaded APIs, and scanner responses to settle.

4. **Better live visibility**
   - The dashboard shows where the scan currently is: page crawl, API Intelligence, scanner name, check name, target, attempt count, and current verdict.
   - Logs should read like a running audit transcript, not just a start/finish feed.

## Core Concepts

### Scan Trace Event

Add a structured trace event model for every tested check:

```json
{
  "id": "trace_rate_limit_check_login_burst_001",
  "timestamp": "2026-06-13T04:30:00Z",
  "scanner": "rate_limit_check",
  "check_name": "Login burst rate limit",
  "check_family": "Rate Limiting",
  "target": "POST /api/auth/login",
  "target_url": "http://localhost:4000/api/auth/login",
  "status": "failed",
  "security_expectation": "Repeated failed login attempts should receive HTTP 429 with Retry-After by attempt 6.",
  "common_exploit": "Credential stuffing and brute-force login burst",
  "actions": [
    {
      "label": "burst attempt 1",
      "request": {
        "method": "POST",
        "url": "http://localhost:4000/api/auth/login",
        "headers": {"content-type": "application/json"},
        "json": {"email": "probe@vibe-iterator-test.invalid", "password": "[REDACTED]"}
      },
      "response": {
        "status": 401,
        "headers": {"content-type": "application/json"},
        "json": {"error": "Invalid credentials"}
      },
      "duration_ms": 42
    }
  ],
  "observed_behavior": "10 consecutive attempts returned 401. No 429 or Retry-After was observed.",
  "verdict_reason": "The endpoint allowed repeated login attempts without throttling.",
  "recommendation": "Add IP plus account-target rate limiting and return 429 with Retry-After.",
  "finding_id": "rate_limit_check:login:..."
}
```

### Trace Statuses

- `failed`: the app behavior violated the security expectation and created a finding.
- `passed`: the app behaved safely for the tested check.
- `skipped`: the check was not applicable or did not have enough prerequisites.
- `inconclusive`: the scanner could not gather enough evidence to decide.
- `error`: the scanner hit an internal/runtime error but the scan continued.

`failed` entries should link to a `Finding`. Other statuses should not create findings.

### API Intelligence As A Trace Producer

API Intelligence should emit trace entries for its own work, not just feed other scanners:

- observed network endpoint captured from browser traffic
- hidden parameter inferred from matching endpoint context
- safe mode decision for public targets
- aggressive mode decision for localhost/private targets
- route candidate probed
- method candidate probed
- endpoint accepted into inventory
- endpoint rejected as 404/405/501 or generic route echo
- endpoint skipped due to timeout, caps, or mode

Example:

```json
{
  "scanner": "api_intelligence",
  "check_name": "Aggressive route candidate probe",
  "check_family": "API Inventory",
  "target": "POST /api/auth/verify",
  "status": "passed",
  "security_expectation": "Only real endpoints should be fed into active scanners.",
  "common_exploit": "Route brute-force API surface discovery",
  "observed_behavior": "The endpoint returned generic auth middleware JSON without route-specific evidence.",
  "verdict_reason": "The route was rejected from rate-limit expansion to avoid a false positive.",
  "recommendation": null
}
```

This makes the intelligence layer explain what it found, what it rejected, and why downstream scanners tested a given endpoint.

### Common Exploit Narrative

Each active check should use the same human-readable narrative pattern:

1. **What we ran**
   - "We ran a credential-stuffing burst against your login endpoint."
   - "We sent a reflected XSS marker through this query parameter."
   - "We replayed this API request without authentication."
   - "We tested this proxy-like URL parameter for SSRF callback behavior."
   - "We submitted a prompt-injection style payload to an AI/chat endpoint." This applies when an AI/prompt scanner exists or when a future scanner is added.

2. **What your app returned**
   - HTTP status, content type, selected headers, formatted JSON response, body excerpt, redirect target, callback receipt, WebSocket handshake status, or browser behavior.

3. **What behavior we observed**
   - Examples: throttled at attempt 6, reflected payload was encoded, unauth replay returned 401, proxy callback was not triggered, prompt-injection payload was treated as user data.

4. **Verdict**
   - Passed, failed, skipped, inconclusive, or error.

5. **Recommendation**
   - Present only for failed checks and findings.
   - Passed checks should say why they passed, not suggest unnecessary changes.

## Timing And Pacing

Add a `scan_timing` config section:

```yaml
scan_timing:
  profile: balanced # fast | balanced | thorough | custom
  page_load_wait_seconds: 3
  between_pages_seconds: 1
  between_scanners_seconds: 1
  between_active_probes_ms: 500
  request_timeout_seconds: 8
  capture_network_idle_seconds: 2
```

Suggested profiles:

| Profile | Intended use | Behavior |
| --- | --- | --- |
| `fast` | Local quick feedback | Minimal waits, current-ish speed, lower capture depth |
| `balanced` | Default scans | 3 second page wait, short scanner/probe intervals |
| `thorough` | Pre-release audit | 5 second page wait, longer network idle capture, slower active probes |
| `custom` | Advanced users | Uses explicit config values |

The dashboard should expose a pacing selector with a short warning: slower scans capture more network behavior and produce richer evidence, but they will take longer and may send active probes over a longer window.

## Live Dashboard UX

The live scan view should add structured progress events:

```text
Crawling /dashboard
Waiting 4s for page load and network idle
Captured 18 requests, 2 console warnings

Running API Intelligence
Observed GET /api/projects from browser traffic
Probed POST /api/auth/verify -> rejected generic auth middleware response

Running rate_limit_check
Testing common exploit: credential stuffing burst on POST /api/auth/login
Attempt 1/10 -> 401 application/json
Attempt 6/10 -> 429 Retry-After: 60
Verdict: passed, rate limit active

Running xss_check
Testing reflected XSS marker on /search?q=
Response: 200 text/html
Verdict: passed, marker was encoded
```

The UI does not need to show every raw JSON body inline during the live run. It should show concise progress and link the full trace in results.

## Results UX

Add an audit-oriented results structure:

1. **Findings**
   - Existing finding cards remain the primary view.
   - Each finding gets a "Trace" panel that shows the exact failed check, requests, responses, behavior, verdict, and recommendation.

2. **Passed Checks**
   - Group by scanner and check family.
   - Show target, common exploit/probe, behavior observed, and why it passed.
   - No remediation text unless the check failed.

3. **Skipped / Inconclusive / Errors**
   - Explain what could not be tested and why.
   - Examples: missing second account, missing upload form, timeout, no WebSocket targets discovered, no GraphQL endpoint discovered.

4. **API Intelligence Trace**
   - Show inventory decisions, accepted endpoints, rejected route candidates, inferred parameters, and mode/cap decisions.

5. **Raw Evidence Appendix**
   - Expandable request/response entries.
   - JSON responses rendered as formatted JSON when parseable.
   - Body excerpts capped and redacted.

## Export Report UX

The exported HTML report should include:

- Executive Summary
- Findings
- Passed Checks
- Skipped / Inconclusive / Errors
- API Inventory
- API Intelligence Trace
- Scan Trace Appendix
- Timing profile and wait settings
- Redaction notice

For size control:

- Main report sections summarize each trace entry.
- The appendix contains expandable detail.
- Very large bodies are truncated with byte counts.
- A future option can export full JSON separately, but Phase 10 should keep HTML self-contained.

## Redaction And Safety

All trace evidence must pass through a shared redaction layer before storage, dashboard display, or export.

Redact:

- passwords
- cookies
- authorization headers
- JWTs
- API keys
- Supabase service keys
- session tokens
- refresh tokens
- CSRF tokens
- likely secret query parameters

Mask:

- non-test emails as `u***@domain.com`
- long IDs where full value is not needed

Preserve:

- HTTP status
- header names
- safe response metadata
- short body excerpts
- parseable JSON structure with sensitive values replaced

## Architecture

### New Module

Create `vibe_iterator/evidence/trace.py`:

- `TraceStatus`
- `TraceAction`
- `ScanTraceEvent`
- `TraceRecorder`
- redaction helpers
- JSON serialization helpers

### Runner Integration

`ScanRunner` should create one `TraceRecorder` per scan and pass it to scanners through `listeners` or a small scan context object.

The runner emits live events when trace entries are created:

- `trace_event`
- `trace_summary`
- `page_crawl_started`
- `page_crawl_waiting`
- `page_crawl_completed`
- `scanner_check_started`
- `scanner_check_completed`

### Scanner Integration

Scanner migration should be incremental:

1. `rate_limit_check`
2. `api_intelligence`
3. `xss_check`
4. `api_exposure`
5. `csrf_check`
6. `ssrf_check`
7. `path_traversal_check`
8. `open_redirect_check`
9. Remaining scanners

Each scanner should record both failed and passed checks when it actively tests something. Passive scanners may record one trace entry per meaningful inspected response group rather than every single network item.

## Non-Goals

- Do not turn the live UI into a raw packet viewer.
- Do not store unredacted secrets in scan history or exports.
- Do not require every scanner to migrate in the first implementation slice.
- Do not make slower timing the only mode; fast local feedback remains useful.
- Do not create remediation text for passed checks.

## Implementation Slices

### Phase 10A - Timing And Live Progress

- Add `scan_timing` config and profile resolution.
- Slow page crawl and scanner/probe pacing according to profile.
- Emit live progress events for page waits, scanner starts, scanner check starts, and scanner check completions.
- Update dashboard logs to show current page/scanner/check.

### Phase 10B - Trace Model And Rate Limit Pilot

- Add trace dataclasses, recorder, serialization, and redaction.
- Integrate recorder into `ScanRunner`.
- Migrate `rate_limit_check` to record failed, passed, skipped, and inconclusive checks.
- Add trace output to in-memory and JSON scan results.

### Phase 10C - API Intelligence Trace

- Emit API Intelligence trace events for observed endpoints, route probes, accepted inventory entries, rejected candidates, hidden parameter inference, mode decisions, caps, and timeouts.
- Link scanner trace entries back to inventory source where relevant.

### Phase 10D - Results And Export

- Add Passed Checks, Skipped/Inconclusive, API Intelligence Trace, and Scan Trace Appendix to dashboard results.
- Add the same sections to exported HTML.
- Render parseable JSON responses as formatted JSON.

### Phase 10E - Scanner Expansion

- Migrate the highest-value active scanners after rate limiting:
  - `xss_check`
  - `api_exposure`
  - `csrf_check`
  - `ssrf_check`
  - `path_traversal_check`
  - `open_redirect_check`
  - `graphql_check`
  - `webhook_check`
  - `websocket_check`
  - `unsafe_payload_check`
  - `file_upload_check`

## Verification

- Unit tests for timing profile resolution.
- Unit tests for trace redaction.
- Unit tests for trace serialization and scan result persistence.
- Scanner tests proving `rate_limit_check` records:
  - failed burst with request/response evidence
  - passed burst with 429 and Retry-After
  - skipped missing endpoint
  - inconclusive timeout
- API Intelligence tests proving accepted and rejected candidates become trace entries.
- Server route tests proving trace events appear in `/api/scan/results`.
- Frontend static contract tests proving results UI includes Passed Checks and Scan Trace sections.
- Report generator tests proving exported HTML includes trace sections and redacted JSON evidence.
- Full suite:
  - `python -m pytest -q`
  - `python scripts/check_scanner_exposure.py`
