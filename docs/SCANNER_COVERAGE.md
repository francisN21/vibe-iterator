# Scanner Coverage Map

This page is the documentation contract for Vibe Iterator scanner coverage. Every scanner registered in `vibe_iterator.engine.runner._SCANNER_MODULE_MAP` must have a matching section here with the scanner id as a heading.

The automated gate is `python scripts/check_scanner_exposure.py`. It compares registered scanners, stage presets, dashboard metadata, importability, and this page. If a new scanner is added without documentation here, the gate fails and signals that docs need to be updated.

## Coverage Rules

- Each scanner section must use a level-three heading with the scanner id in backticks.

```markdown
### `data_leakage` - Data Leakage
```
- The scanner id must match the key in `_SCANNER_MODULE_MAP`, `_SCANNER_META`, and `_DEFAULT_STAGES`.
- Each scanner section should explain what it tests, the evidence it expects, whether it mutates state, which stacks it applies to, and how API Intelligence or discovery feeds it.
- `docs/SCANNERS.md` remains the implementation contract. This page is the product-facing coverage map and the automated doc coverage anchor.

## Scanner Index

| Scanner | Label | Category | Stacks | Stages | State | Risk |
| --- | --- | --- | --- | --- | --- | --- |
| `abuse_rate_limit_check` | Abuse Rate Limits | Abuse Prevention | any | pre-deploy, post-deploy, all | mutates state | high |
| `api_exposure` | Unprotected APIs | API Security | any | pre-deploy, post-deploy, all | read-only | medium |
| `api_key_exposure` | API Key Exposure | Data Leakage | any | safe-live, post-deploy, all | read-only | low |
| `auth_check` | Auth & Sessions | Authentication | any | dev, pre-deploy, post-deploy, all | read-only | medium |
| `bucket_limits` | Storage Limits | Access Control | supabase | pre-deploy, post-deploy, all | mutates state | high |
| `client_tampering` | Client Tampering | Client-Side Tampering | any | dev, pre-deploy, all | mutates state | high |
| `cors_check` | CORS | Misconfiguration | any | safe-live, post-deploy, all | read-only | low |
| `csrf_check` | CSRF | API Security | any | pre-deploy, all | mutates state | high |
| `data_leakage` | Data Leakage | Data Leakage | any | dev, safe-live, pre-deploy, post-deploy, all | read-only | low |
| `file_upload_check` | File Upload | File Upload | any | pre-deploy, all | mutates state | high |
| `firebase_auth` | Firebase Auth | Authentication | firebase | dev, pre-deploy, post-deploy, all, firebase | read-only | medium |
| `firebase_firestore` | Firestore Rules | Access Control | firebase | pre-deploy, post-deploy, all, firebase | mutates state | high |
| `firebase_functions` | Cloud Functions | API Security | firebase | pre-deploy, post-deploy, all, firebase | read-only | medium |
| `firebase_rtdb` | Realtime Database | Access Control | firebase | pre-deploy, post-deploy, all, firebase | mutates state | high |
| `firebase_storage` | Storage Rules | Access Control | firebase | pre-deploy, post-deploy, all, firebase | mutates state | high |
| `graphql_check` | GraphQL | API Security | any | pre-deploy, all | read-only | low |
| `http_method_tampering` | Method Tampering | Misconfiguration | any | pre-deploy, post-deploy, all | mutates state | high |
| `idor_check` | IDOR | Access Control | any | pre-deploy, post-deploy, all | read-only | medium |
| `info_disclosure` | Info Disclosure | Misconfiguration | any | safe-live, pre-deploy, post-deploy, all | read-only | low |
| `mass_assignment` | Mass Assignment | Access Control | any | pre-deploy, post-deploy, all | mutates state | high |
| `open_redirect_check` | Open Redirect | Misconfiguration | any | safe-live, pre-deploy, all | read-only | low |
| `path_traversal_check` | Path Traversal | Access Control | any | pre-deploy, all | read-only | medium |
| `rate_limit_check` | Rate Limiting | Rate Limiting | any | pre-deploy, post-deploy, all | read-only | medium |
| `rls_bypass` | RLS Bypass | Access Control | supabase | pre-deploy, all | read-only | medium |
| `sql_injection` | SQL Injection | Injection | any | pre-deploy, post-deploy, all | mutates state | high |
| `ssrf_check` | SSRF | API Security | any | pre-deploy, all | read-only | high |
| `tier_escalation` | Tier Escalation | Access Control | supabase | pre-deploy, all | mutates state | high |
| `unsafe_payload_check` | Unsafe Payloads | Injection | any | pre-deploy, all | mutates state | high |
| `webhook_check` | Webhooks | API Security | any | pre-deploy, all | mutates state | high |
| `websocket_check` | WebSockets | API Security | any | safe-live, pre-deploy, all | read-only | low |
| `xss_check` | XSS | Injection | any | pre-deploy, all | mutates state | high |

## Scanner Details

### `abuse_rate_limit_check` - Abuse Rate Limits

- Tests signup, contact, waitlist, password reset, magic-link, OTP, and verification resend flows for missing abuse throttles while rotating scanner-owned email addresses.
- Uses API Intelligence endpoint inventory, observed POST bodies, captured auth/contact payloads, and built-in route heuristics to preserve realistic required fields during probes.
- Reports only when repeated attempts are accepted without rate limiting, duplicate suppression, challenge gates, retry/backoff guidance, or other abuse-prevention evidence.
- Mutates state when enabled because accepted probes can create accounts, send emails, submit contact messages, or trigger verification workflows.

### `api_exposure` - Unprotected APIs

- Tests captured and inventory-fed API requests without authentication headers.
- Looks for endpoints that return protected data without a valid session.
- Uses browser network traffic, API Intelligence inventory, and protected route hints.
- Reports only when replay evidence shows unauthenticated protected-resource access.

### `api_key_exposure` - API Key Exposure

- Searches network traffic, response bodies, browser storage, and console output for leaked provider keys.
- Covers Stripe, AWS, GitHub, OpenAI, and similar key formats.
- Suppresses known placeholders and public client keys.
- Read-only and suitable for safe-live and post-deploy scans.

### `auth_check` - Auth & Sessions

- Audits token storage, JWT validation, session fixation, brute-force controls, password reset, auth bypass, and OAuth handling.
- Uses configured login flow, captured authenticated traffic, and optional second-account checks.
- Requires unauthenticated replay or route-load proof for protected resource findings.
- Skips second-account sub-checks when optional credentials are absent.

### `bucket_limits` - Storage Limits

- Checks Supabase Storage limits, file type restrictions, upload counts, and public access rules.
- Uses Supabase storage URLs and the live authenticated browser session.
- Separates discovery-only evidence from accepted upload proof.
- Mutates state by attempting probe uploads.

### `client_tampering` - Client Tampering

- Modifies localStorage, cookies, and request bodies to test server-side enforcement.
- Targets role, admin, permission, plan, and tier values controlled by the client.
- Requires structured server acceptance evidence before reporting.
- Restores browser/session state where possible.

### `cors_check` - CORS

- Sends crafted Origin headers to detect unsafe cross-origin policy behavior.
- Covers wildcard, reflected, null-origin, credentialed, and permissive preflight cases.
- Uses direct response header evidence.
- Read-only and safe-live eligible.

### `csrf_check` - CSRF

- Replays cookie-authenticated unsafe requests with cross-site Origin headers.
- Strips CSRF headers to check whether the server still accepts the request.
- Reports only when a cross-site unsafe request is accepted without valid CSRF proof.
- Mutates state because it sends unsafe requests.

### `data_leakage` - Data Leakage

- Detects exposed auth tokens, UUIDs, PII, sensitive response fields, and secrets.
- Reads CDP network events, browser storage, and console logs.
- Adds proof-quality labels and dedupes repeated console token logs.
- Read-only and available in dev, safe-live, and full scans.

### `file_upload_check` - File Upload

- Probes upload endpoints with executable extensions, dangerous MIME types, SVG/HTML polyglots, and the harmless EICAR test string.
- Uses captured upload endpoints and API Intelligence candidates.
- Reports when dangerous content is accepted by the upload handler.
- Mutates state by uploading probe files.

### `firebase_auth` - Firebase Auth

- Checks Firebase Auth for anonymous signup, account enumeration, weak flows, and token leakage.
- Uses Firebase toolkit endpoints and observed auth responses.
- Reports from runtime API behavior instead of static config guesses.
- Firebase-only and read-only in current metadata.

### `firebase_firestore` - Firestore Rules

- Probes Firestore rules for unauthenticated reads, writes, IDOR, and mass assignment.
- Uses Firestore REST endpoints and Firebase project configuration.
- Requires API response proof that rules allowed an unsafe operation.
- Mutates state when write probes are accepted.

### `firebase_functions` - Cloud Functions

- Tests Firebase Cloud Functions for unauthenticated access, token leakage, and permissive CORS.
- Uses observed function URLs, response headers, and response bodies.
- Reports when functions expose data or accept unauthenticated invocation.
- Function calls can trigger server-side workflows even when metadata marks the scanner read-only.

### `firebase_rtdb` - Realtime Database

- Probes Realtime Database rules for open reads, writes, deletes, and sensitive data exposure.
- Uses Firebase database URLs and RTDB REST endpoints.
- Requires response proof that an unsafe path is accessible.
- Mutates state when write or delete probes are accepted.

### `firebase_storage` - Storage Rules

- Checks Firebase Storage rules for public downloads, uploads, object listing, and cross-user access.
- Uses storage bucket endpoints and object paths.
- Reports accepted storage operations or public object access with response proof.
- Mutates state when upload probes are accepted.

### `graphql_check` - GraphQL

- Probes GraphQL endpoints for public introspection, unauthenticated sensitive data, and missing depth controls.
- Uses API Intelligence GraphQL endpoints and observed GraphQL traffic.
- Requires GraphQL JSON proof such as `__schema`, sensitive unauthenticated data, or accepted nested queries.
- Read-only and included in pre-deploy and all scans.

### `http_method_tampering` - Method Tampering

- Sends unexpected DELETE, PUT, PATCH, and method-override variants to endpoints that normally expect GET or POST.
- Uses captured API endpoints, backend URL rewrite support, and Origin headers.
- Reports when an unsafe method is accepted in a way that bypasses controls.
- Mutates state because unsafe HTTP verbs can perform real writes or deletes.

### `idor_check` - IDOR

- Swaps numeric or identifier-like resource IDs to detect cross-user or cross-record access.
- Uses captured requests, API Inventory numeric endpoints, and auth context.
- Reports only when response evidence indicates unauthorized object access.
- Read-only in metadata, but target endpoints may log access attempts.

### `info_disclosure` - Info Disclosure

- Detects stack traces, debug output, verbose errors, version banners, environment-style content, and accidental diagnostics.
- Uses network responses, observed API traffic, and common sensitive paths.
- Applies false-positive filters before reporting.
- Read-only and included in safe-live scans.

### `mass_assignment` - Mass Assignment

- Injects extra fields such as `role`, `is_admin`, plan, or permission flags into write requests.
- Uses captured write requests, API Intelligence parameters, and JSON bodies.
- Requires proof that the server accepted and returned an injected privileged field.
- Mutates state by sending write probes.

### `open_redirect_check` - Open Redirect

- Rewrites redirect-like parameters to attacker-controlled URLs.
- Uses captured requests and API Intelligence redirect-tagged parameters.
- Reports only when the response `Location` header points outside allowed frontend/backend origins.
- Read-only and safe-live eligible.

### `path_traversal_check` - Path Traversal

- Injects traversal payloads into file/path parameters.
- Uses captured file/path parameters and API Intelligence file-tagged parameters.
- Requires high-confidence file signatures such as environment key/value content or passwd-style records.
- Read-only but active.

### `rate_limit_check` - Rate Limiting

- Sends bounded bursts to authentication endpoints.
- Detects missing rate limits, lockout denial-of-service risk, and missing `Retry-After`.
- Uses API Intelligence auth POST endpoints, configured login URL variants, and captured auth traffic.
- Read-only in metadata but intentionally noisy.

### `rls_bypass` - RLS Bypass

- Uses the live Supabase client/session to query tables that Row Level Security should block.
- Uses Supabase session data, PostgREST URLs, and optional second-account checks.
- Reports when queries return data that policies should deny.
- Supabase-only, with second-account checks skipped when optional credentials are absent.

### `sql_injection` - SQL Injection

- Sends SQL injection payloads through captured API endpoints, ORM-style query parameters, and PostgREST filters.
- Looks for runtime SQL errors, boolean/time behavior, or PostgREST filter bypass proof.
- Uses captured API requests, PostgREST URLs, query parameters, and body fields.
- Mutates state in metadata because active injection probes can affect server behavior.

### `ssrf_check` - SSRF

- Injects scanner-controlled callback URLs into URL-like parameters.
- Uses captured URL-like parameters and API Intelligence SSRF-tagged parameters.
- Reports only when the local callback listener receives a request from the target app.
- Read-only for target data but uses an active callback listener.

### `tier_escalation` - Tier Escalation

- Tampers with subscription tier or plan values.
- Uses browser storage, cookies, API responses, and Supabase RPC where applicable.
- Requires structured tier fields or Supabase RPC reflection proof.
- Mutates state and should run only against owned apps or staging.

### `unsafe_payload_check` - Unsafe Payloads

- Sends harmless SSTI arithmetic markers and malformed parser payloads.
- Targets render, template, parser, and deserialization-style endpoints.
- Reports only when a marker is evaluated or a known unsafe parser error appears.
- Mutates state in metadata because probes can reach server parsers.

### `webhook_check` - Webhooks

- Replays webhook-style deliveries with missing or invalid signature headers.
- Uses captured webhook endpoints and provider-like payloads.
- Reports only when unsigned or invalidly signed events are processed.
- Mutates state because accepted webhooks can trigger business workflows.

### `websocket_check` - WebSockets

- Attempts WebSocket upgrades without auth and from untrusted Origins.
- Uses observed WebSocket URLs and backend URL rewrite support.
- Reports when the socket handshake completes without required auth or origin controls.
- Read-only and safe-live eligible.

### `xss_check` - XSS

- Injects reflected, stored, and DOM XSS payloads into discovered inputs, URL parameters, and relevant API responses.
- Uses discovered input surfaces, URL parameters, captured requests, and DOM state.
- Requires reflection, execution indicators, or browser-observed DOM behavior tied to the payload.
- Mutates state and is intentionally excluded from post-deploy presets.
