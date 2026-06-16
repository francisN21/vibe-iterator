# CONFIG.md — Configuration Schema

## `.env` (secrets only)

Secrets and credentials live here. Never committed to git.

```
# Test account credentials (required)
VIBE_ITERATOR_TEST_EMAIL=test@example.com
VIBE_ITERATOR_TEST_PASSWORD=testpassword123

# Target URL (can also be set via CLI flag)
VIBE_ITERATOR_TARGET=http://localhost:3000

# GUI port (default 3001)
VIBE_ITERATOR_PORT=3001

# Optional: Supabase project details for deeper scanning
VIBE_ITERATOR_SUPABASE_URL=https://xxx.supabase.co
VIBE_ITERATOR_SUPABASE_ANON_KEY=eyJ...

# Optional: Second test account for cross-user testing (IDOR, RLS)
VIBE_ITERATOR_TEST_EMAIL_2=test2@example.com
VIBE_ITERATOR_TEST_PASSWORD_2=testpassword456
```

### Required vs Optional

| Variable | Required | Purpose |
|----------|----------|---------|
| `VIBE_ITERATOR_TEST_EMAIL` | Yes | Primary test account email |
| `VIBE_ITERATOR_TEST_PASSWORD` | Yes | Primary test account password |
| `VIBE_ITERATOR_TARGET` | Yes (or via CLI) | Target app URL |
| `VIBE_ITERATOR_PORT` | No (default: 3001) | Dashboard GUI port |
| `VIBE_ITERATOR_SUPABASE_URL` | No | Enables deeper Supabase-specific scans |
| `VIBE_ITERATOR_SUPABASE_ANON_KEY` | No | Used for direct Supabase API testing |
| `VIBE_ITERATOR_TEST_EMAIL_2` | No | Enables cross-user IDOR/RLS testing |
| `VIBE_ITERATOR_TEST_PASSWORD_2` | No | Second test account password |
| `VIBE_ITERATOR_BACKEND_URL` | No | Backend API URL when frontend and backend run on different ports — scanners probe this directly while Selenium crawls `TARGET` |

When `VIBE_ITERATOR_BACKEND_URL` is set, runtime API probes target that backend directly and send an `Origin` header derived from `VIBE_ITERATOR_TARGET`.

---

## `vibe-iterator.config.yaml` (scan scope)

Defines what pages to crawl, which scanners to run per stage, and technology detection.

```yaml
target: ${VIBE_ITERATOR_TARGET}

api_intelligence:
  mode: auto # auto | safe | aggressive | off
  max_route_candidates: 200
  max_methods_per_route: 6
  max_hidden_params_per_endpoint: 20
  request_timeout_seconds: 3
  total_timeout_seconds: 45
  wordlists:
    routes: builtin
    params: builtin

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

scan_timing:
  profile: balanced # fast | balanced | thorough | custom
  page_load_wait_seconds: 3.0
  between_pages_seconds: 1.0
  between_scanners_seconds: 1.0
  between_active_probes_ms: 500
  request_timeout_seconds: 8.0
  capture_network_idle_seconds: 2.0

# Pages to crawl (order matters — login page should come first if auth is needed)
pages:
  - /
  - /login
  - /dashboard
  - /profile
  - /settings
  - /upload

# Stage-specific scanner selection
stages:
  dev:
    scanners: [data_leakage, auth_check, client_tampering, firebase_auth]
    description: "Catch basics during development"
  safe-live:
    scanners: [data_leakage, api_key_exposure, cors_check, info_disclosure, open_redirect_check, websocket_check]
    description: "Reduced-risk live smoke scan"
  pre-deploy:
    scanners: [data_leakage, auth_check, client_tampering, rls_bypass, tier_escalation, bucket_limits, sql_injection, xss_check, api_exposure, mass_assignment, info_disclosure, idor_check, http_method_tampering, rate_limit_check, abuse_rate_limit_check, open_redirect_check, path_traversal_check, ssrf_check, csrf_check, graphql_check, webhook_check, websocket_check, unsafe_payload_check, file_upload_check, firebase_firestore, firebase_rtdb, firebase_storage, firebase_auth, firebase_functions]
    description: "Full audit before going live"
  post-deploy:
    scanners: [cors_check, data_leakage, auth_check, api_exposure, api_key_exposure, bucket_limits, sql_injection, mass_assignment, info_disclosure, idor_check, http_method_tampering, rate_limit_check, abuse_rate_limit_check, firebase_firestore, firebase_rtdb, firebase_storage, firebase_auth, firebase_functions]
    description: "External-facing checks on live site"
  all:
    scanners: [data_leakage, rls_bypass, tier_escalation, bucket_limits, auth_check, client_tampering, sql_injection, cors_check, xss_check, api_exposure, api_key_exposure, mass_assignment, info_disclosure, idor_check, http_method_tampering, rate_limit_check, abuse_rate_limit_check, open_redirect_check, path_traversal_check, ssrf_check, csrf_check, graphql_check, webhook_check, websocket_check, unsafe_payload_check, file_upload_check, firebase_firestore, firebase_rtdb, firebase_storage, firebase_auth, firebase_functions]
    description: "Run every scanner regardless of stage"
  firebase:
    scanners: [firebase_firestore, firebase_rtdb, firebase_storage, firebase_auth, firebase_functions]
    description: "Firebase-specific security audit"

# Technology detection (auto-detect if not specified — see Auto-Detection section below)
stack:
  backend: supabase     # supabase | firebase | custom
  auth: supabase-auth   # supabase-auth | firebase-auth | custom
  storage: supabase     # supabase | s3 | custom
```

---

## Stage Profiles

### DEV — "Catch basics during development"
- **When:** During active development, run frequently
- **Scanners:** `data_leakage`, `auth_check`, `client_tampering`, `firebase_auth`
- **Focus:** Quick feedback loop — catch leaked tokens, weak auth, and client-side trust issues early
- **Speed:** Fast (4 scanners; Firebase Auth is skipped unless the target stack is Firebase)

### PRE-DEPLOY — "Full audit before going live"
- **When:** Before deploying to production, run once before each release
- **Scanners:** Generic pre-deploy scanner set plus all five Firebase scanners
- **Focus:** Comprehensive — everything that could be exploited in production
- **Speed:** Thorough (29 scanners; stack-specific scanners are skipped when unavailable)

### SAFE LIVE — "Reduced-risk live smoke scan"
- **When:** Shared environments, staging, or production smoke checks where writes, uploads, brute/pressure tests, and high-risk payloads should stay off by default
- **Scanners:** `data_leakage`, `api_key_exposure`, `cors_check`, `info_disclosure`, `open_redirect_check`, `websocket_check`
- **Focus:** Low-impact signals from passive inspection plus bounded header/redirect/handshake probes
- **Speed:** Fast (6 scanners; still review report contents before sharing because read-only checks can capture sensitive data)
- **Triggered by:** `SAFE LIVE` dashboard stage card or `--stage safe-live` CLI flag

### POST-DEPLOY — "External-facing checks on live site"
- **When:** After deployment, run against the live URL
- **Scanners:** Generic post-deploy scanner set plus all five Firebase scanners
- **Focus:** External attack surface — what's visible and exploitable from outside
- **Speed:** Moderate (18 scanners; stack-specific scanners are skipped when unavailable)

### ALL — "Run every scanner regardless of stage"
- **When:** Deep audit, debugging, CI pipeline where you want maximum coverage
- **Scanners:** Every registered scanner in a logical order (data first, auth second, injection last)
- **Focus:** Complete — every check the tool can perform
- **Speed:** Slow (all scanners; stack-specific scanners are skipped when unavailable)
- **Triggered by:** "ALL SCANNERS" toggle in the dashboard home, or `--stage all` CLI flag

### FIREBASE — "Firebase-specific security audit — all five Firebase scanners"
- **When:** Firebase-backed projects only; run as a focused audit alongside or instead of `pre-deploy`
- **Scanners:** `firebase_firestore`, `firebase_rtdb`, `firebase_storage`, `firebase_auth`, `firebase_functions`
- **Focus:** Firebase-native attack surface — Security Rules misconfigurations, RTDB open access, unauthenticated Cloud Function calls, auth weaknesses, Storage rule bypasses
- **Speed:** Moderate (5 scanners — expect 5–10 minutes)
- **Triggered by:** Firebase panel in the dashboard home, Firebase stage card, or `--stage firebase` CLI flag

### DISCOVER — "Spider stage — maps attack surface, writes scoped discovery memory"
- **When:** Before running any other stages; maps pages and API endpoints your app exposes
- **What it does:** Runs sitemap fetcher, BFS DOM crawler, JavaScript framework route extractor, and API endpoint harvester (not scanners)
- **Output:** `vibe-iterator.discovery-memory.json` keyed by frontend/backend pair, plus a legacy `vibe-iterator.discovered.yaml` sidecar for compatibility
- **Focus:** Coverage — find crawlable pages and API endpoints, then reuse only the discovery data that belongs to the current target pair
- **Speed:** Fast (10–30 seconds for most apps; scales with site size)
- **Triggered by:** `--stage discover` CLI flag

---

### `spider` (optional)

Configures endpoint discovery behavior when running `--stage discover`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `max_pages` | int | `30` | Stop crawl after this many unique pages |
| `max_depth` | int | `3` | Do not follow links deeper than this hop count |

**Discovery memory:** After a discover run, `vibe-iterator.discovery-memory.json` is written beside your config. All subsequent scan stages merge only the `pages` saved for the current normalized frontend/backend pair. Examples:

```text
frontend=https://sharkyspestcontrolbayarea.com|backend=https://api.sharkyspestcontrolbayarea.com
frontend=https://determinext.com|backend=https://api.determinext.com
frontend=http://localhost:3000|backend=http://localhost:4000
```

Delete `vibe-iterator.discovery-memory.json` to reset all saved crawled pages and force a fresh discovery pass. Unscoped legacy `vibe-iterator.discovered.yaml` files are ignored during config loading to avoid cross-app route leakage; legacy sidecars with matching target metadata can still be merged.

**Example:**
```yaml
spider:
  max_pages: 50
  max_depth: 4
```

---

### `api_intelligence` (optional)

Configures API inventory generation and scanner expansion.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `mode` | string | `auto` | One of `auto`, `safe`, `aggressive`, or `off`. |
| `max_route_candidates` | int | `200` | Maximum candidate routes considered during aggressive expansion. |
| `max_methods_per_route` | int | `6` | Maximum HTTP methods tested per aggressive route candidate. |
| `max_hidden_params_per_endpoint` | int | `20` | Maximum inferred or hidden parameters attached to each endpoint. |
| `request_timeout_seconds` | int | `3` | Per-request timeout for bounded API intelligence probes. |
| `total_timeout_seconds` | int | `45` | Overall time budget for aggressive API inventory expansion. |
| `wordlists.routes` | string | `builtin` | Route wordlist source. |
| `wordlists.params` | string | `builtin` | Parameter wordlist source. |

Mode behavior:

| Mode | Behavior |
|------|----------|
| `auto` | Resolves public domains to `safe`; resolves localhost, loopback, private IPs, and `.local` hosts to `aggressive`. |
| `safe` | Builds inventory from observed browser traffic and inferred parameters without route brute forcing. |
| `aggressive` | Adds bounded route, method, and hidden-parameter probing. Use on local or isolated targets you own. |
| `off` | Skips API inventory generation and inventory-fed scanner expansion. |

Aggressive mode can generate extra HTTP requests against candidate API routes and methods. Do not use it on production domains unless you have permission, test accounts, and rate-limit headroom.

Inventory output includes method, URL, normalized path, status codes, content types, auth hints, source, confidence, risk tags, and parameters. It appears in the dashboard results, scan history, and exported HTML report.

Inventory-fed scanners currently include `api_exposure`, `rate_limit_check`, `abuse_rate_limit_check`, `mass_assignment`, `idor_check`, `ssrf_check`, `path_traversal_check`, `open_redirect_check`, and `graphql_check`.

---

### `abuse_rate_limit` (optional)

Configures Abuse Protection Probes for `abuse_rate_limit_check`.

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

Mode behavior:

| Mode | Behavior |
|------|----------|
| `auto` | Uses `balanced` for localhost, loopback, private IPs, and `.local` targets; uses `safe` for public targets. |
| `off` | Skips Abuse Protection Probes. |
| `safe` | Sends 2 low-noise probes only to confirmed abuse-prone endpoints. |
| `balanced` | Sends up to 5 attempts per enabled flow and expects throttling, duplicate suppression, or challenge evidence. |
| `aggressive` | Sends up to 10 attempts and may create accounts or submit contact/waitlist messages. Use only on owned local or isolated targets. |

These probes can trigger emails, create accounts, or submit messages when the target accepts them. Do not include `abuse_rate_limit_check` in `dev` or `safe-live` presets unless you explicitly want those side effects.

---

### `scan_timing` (optional)

Controls crawl and probe pacing. The dashboard exposes this as the Scan pacing selector when starting a scan.

| Profile | Use case |
|---------|----------|
| `fast` | Quick local feedback with shorter waits. |
| `balanced` | Default pacing, waits long enough for ordinary page and network activity. |
| `thorough` | Slower audit mode for richer capture and more complete response evidence. |
| `custom` | Uses explicit timing values from config. |

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `profile` | string | `balanced` | One of `fast`, `balanced`, `thorough`, or `custom`. |
| `page_load_wait_seconds` | float | `3.0` | Wait after each page navigation before capturing page/network state. |
| `between_pages_seconds` | float | `1.0` | Delay between crawled pages. |
| `between_scanners_seconds` | float | `1.0` | Delay between scanners so async browser/network work can settle. |
| `between_active_probes_ms` | int | `500` | Delay between active probe requests such as rate-limit bursts. |
| `request_timeout_seconds` | float | `8.0` | Default timeout budget for active HTTP probes. |
| `capture_network_idle_seconds` | float | `2.0` | Extra capture window after navigation for late network events. |

---

## Stack Auto-Detection

When `stack` is omitted from `vibe-iterator.config.yaml`, the engine auto-detects by inspecting network traffic captured during the initial page crawl:

| Signal | Detected As |
|--------|-------------|
| Requests to `*.supabase.co` | `backend: supabase` |
| `X-Powered-By: supabase-postgrest` response header | `backend: supabase` |
| Supabase anon key pattern (`eyJ...`) in Authorization header | `auth: supabase-auth` |
| Requests to `*.firebaseapp.com` or `googleapis.com/identitytoolkit` | `backend: firebase` |
| Firebase Storage requests (`firebasestorage.googleapis.com`) | `storage: firebase` |
| None of the above | `backend: custom`, `auth: custom`, `storage: custom` |

Auto-detection only affects which backend-specific scanners activate (`rls_bypass`, `tier_escalation`, `bucket_limits` require `backend: supabase`). All generic scanners (`xss_check`, `cors_check`, `api_exposure`, `data_leakage`, `auth_check`, `client_tampering`, `sql_injection`, `rate_limit_check`, `abuse_rate_limit_check`, `open_redirect_check`, `path_traversal_check`, `ssrf_check`, `csrf_check`, `graphql_check`, `webhook_check`, `websocket_check`, `unsafe_payload_check`, `file_upload_check`) run regardless of detected stack.

When auto-detection fires, the dashboard terminal emits: `[INFO] Detected stack: supabase / supabase-auth / supabase`.

---

## Config Loading Priority

1. CLI flags (highest priority) — `--target`, `--stage`, `--port`
2. `POST /api/scan/start` body — `{ stage, scanner_overrides: ["sql_injection", "auth_check"] }` (GUI advanced mode, session-only)
3. `.env` file — secrets and defaults
4. `vibe-iterator.config.yaml` — scan scope and stage definitions
5. Built-in defaults (lowest priority) — port 3001, dev stage

The `scanner_overrides` field is only available from the GUI's Advanced panel. It restricts the stage's scanner list to only the named scanners for that single run — it does not modify the YAML config.

## Config Validation

On startup, the config loader MUST:
1. Check that required `.env` vars are set (test email, password, target)
2. Validate YAML structure (pages is a list, stages have scanners arrays)
3. Verify all scanner names in stage configs map to actual scanner modules
4. Warn (not error) if optional vars like Supabase URL are missing — some scanners will just be skipped
