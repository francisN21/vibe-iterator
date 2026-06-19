<p align="center">
  <h1 align="center">⚡ Vibe Iterator</h1>
  <p align="center"><em>It goes deep into your app so hackers don't have to.</em></p>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/security-runtime%20testing-ff0040.svg?style=for-the-badge" alt="Runtime Security Testing"></a>
  <a href="#"><img src="https://img.shields.io/badge/made%20for-vibe%20coders-00ff41.svg?style=for-the-badge" alt="Made for Vibe Coders"></a>
  <a href="#"><img src="https://img.shields.io/badge/license-MIT-00d4ff.svg?style=for-the-badge" alt="MIT License"></a>
  <a href="#"><img src="https://img.shields.io/badge/python-3.11+-b347d9.svg?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"></a>
  <a href="#"><img src="https://img.shields.io/badge/supabase-first-3ECF8E.svg?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase First"></a>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/PRs-welcome-00ff41.svg?style=flat-square" alt="PRs Welcome"></a>
  <a href="#"><img src="https://img.shields.io/badge/vibe%20coded-and%20secured-ff0040.svg?style=flat-square" alt="Vibe Coded and Secured"></a>
  <a href="#"><img src="https://img.shields.io/badge/goes-deep-ffb000.svg?style=flat-square" alt="Goes Deep"></a>
</p>

```

 ██╗   ██╗██╗██████╗ ███████╗  ██╗████████╗███████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗
 ██║   ██║██║██╔══██╗██╔════╝  ██║╚══██╔══╝██╔════╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
 ██║   ██║██║██████╔╝█████╗    ██║   ██║   █████╗  ██████╔╝███████║   ██║   ██║   ██║██████╔╝
 ╚██╗ ██╔╝██║██╔══██╗██╔══╝    ██║   ██║   ██╔══╝  ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
  ╚████╔╝ ██║██████╔╝███████╗  ██║   ██║   ███████╗██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
   ╚═══╝  ╚═╝╚═════╝ ╚══════╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝

                    )))  ⚡  Runtime Security Testing  ⚡  (((

                              ~ it goes deep ~

```

---

## What is Vibe Iterator?

You built your app with AI. Cool. But did the AI remember to:

- ✅ Validate your Supabase RLS policies?
- ✅ Stop users from changing their subscription tier in localStorage?
- ✅ Keep your JWT tokens out of the browser console?
- ✅ Block SQL injection in your PostgREST filters?
- ✅ Actually enforce upload limits server-side?

Probably not. That's where Vibe Iterator comes in.

**Vibe Iterator is a runtime security testing tool** that launches your app in a real browser, logs in as a test user, pokes around, tampers with things, and **proves** whether your vulnerabilities are actually exploitable — not just theoretically possible.

It then gives you a **copy-paste prompt** you can feed right back to your AI coding assistant to fix every issue it finds.

## What's New in the Current Build

The latest build turns Vibe Iterator into a stronger API security intelligence layer with detailed scan trace evidence and target-aware crawler memory, not just a collection of individual runtime scanners.

- **v0.1.0 release-ready baseline** packages the current dashboard, scanner suite, API Intelligence layer, audit reporting, diagnostic logs, and privacy cleanup into the first public GitHub release.
- **API Intelligence Foundation** builds a method-aware inventory of your app's API surface from browser traffic, configured pages, bounded route discovery, method probing, and hidden parameter inference.
- **Target-scoped discovery memory** saves crawled pages and API surface by frontend/backend pair, so routes from one app are not reused when you scan a different app.
- **Smarter page crawling** now follows same-origin links, form actions, and common SPA route attributes while keeping discovery bounded by the configured spider limits.
- **Manual crawl page overrides** let you inspect discovered pages before a run and add must-hit routes for the current scan without polluting saved discovery memory.
- **Safe-by-default discovery** uses safe API inventory mode for public domains and aggressive mode for localhost/private apps, with a dashboard toggle so users can choose the right scan intensity.
- **Inventory-fed scanners** now share discovered endpoints and parameters with API exposure, rate limiting, abuse protection, mass assignment, IDOR, SSRF, path traversal, open redirect, and GraphQL checks.
- **API Inventory reports** appear in the dashboard and exported HTML report with method, path, status, content type, auth hints, source, confidence, risk tags, and inferred parameters.
- **Per-run diagnostic logs** write timestamped, redacted troubleshooting files under `logs/` so users can share scan failures without committing local artifacts.
- **Login automation is more resilient**: cookie/privacy banners are dismissed when they block submit buttons, same-route session creation is detected, and CSP script-blocking errors are surfaced with actionable diagnostics.
- **False-positive controls are stricter** across the newer scanner families: findings are biased toward runtime proof, structured evidence, replay evidence, accepted mutation proof, callback proof, or protocol handshakes instead of weak text matches.

> 🔍 **Static scanners** read your code and say _"this pattern looks risky."_
>
> ⚡ **Vibe Iterator** runs your app and says _"I just bypassed your subscription tier. Here's the proof."_

---

## How It Works

```
┌─────────────────────────────────────────────────────────┐
│                                                         │
│   You run:  vibe-iterator                               │
│                                                         │
│   ┌─────────────┐    ┌──────────────┐   ┌───────────┐   │
│   │  Dashboard  │◄── │ Scan Engine  │──►│ Selenium  │   │
│   │  localhost: │    │ + Listeners  │   │ + CDP     │   │
│   │  3001       │    │              │   │           │   │
│   └──────┬──────┘    └──────┬───────┘   └─────┬─────┘   │
│          │                  │                 │         │
│     Live scan           Findings           Launches     │
│     progress            + Evidence         your app     │
│     via WebSocket       + LLM Prompts      & tampers    │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

1. **You configure** — Point it at your app with a `.env` file (target URL, test credentials)
2. **You choose a stage** — Dev (quick), Safe Live (reduced-risk smoke), Pre-Deploy (full), or Post-Deploy (production)
3. **It launches your app** — Selenium opens a real browser, logs in, crawls your pages
4. **It maps your API surface** — API Intelligence inventories observed endpoints, safe route candidates, methods, auth hints, and hidden parameters
5. **It attacks your app** — Tampers with tokens, spoofs tiers, injects SQL, checks what leaks in devtools, and feeds discovered endpoints into deeper scanners
6. **It streams results live** — Watch the hacker-themed dashboard as findings roll in
7. **It tells you how to fix it** — Every finding includes a copy-paste prompt for your AI assistant

---

## Quick Start

```bash
# Clone and install
git clone https://github.com/francisN21/vibe-iterator.git
cd vibe-iterator
pip install -e .

# Configure
cp .env.example .env
```

Open `.env` and set three things:

```bash
VIBE_ITERATOR_TEST_EMAIL=test@yourapp.com     # a dedicated test account
VIBE_ITERATOR_TEST_PASSWORD=your-test-password
VIBE_ITERATOR_TARGET=http://localhost:3000    # your app's frontend URL
```

Then launch:

```bash
vibe-iterator
```

Your browser opens to `http://localhost:3001` — select a scan stage, hit **START SCAN**, and watch it work.

**Prefer the CLI?**

```bash
vibe-iterator scan --stage pre-deploy
vibe-iterator scan --stage safe-live
```

**Separate frontend and backend?** If your API runs on a different port or domain than your frontend, add one more line:

```bash
VIBE_ITERATOR_BACKEND_URL=http://localhost:4000   # scanners probe this directly
# VIBE_ITERATOR_TARGET stays as your frontend URL — Selenium still browses there
```

---

## The Dashboard

Vibe Iterator ships with a **hacker-themed control center** on `localhost:3001` — because security testing should look as cool as it is.

### 🏠 Home — Pick Your Stage

Select **DEV**, **SAFE LIVE**, **PRE-DEPLOY**, or **POST-DEPLOY**. Each stage runs a different set of scanners tuned for that phase of your project.

### 📡 Live Scan — Watch It Happen

Split-panel view: a live terminal feed on the left streaming every action in real time, and findings cards appearing on the right as vulnerabilities are discovered.

### 📊 Results — Explore & Fix

Security score, severity breakdown, findings grouped by category. Every finding expands to show evidence, a plain-English explanation, and a **COPY FIX PROMPT** button that copies a ready-to-paste prompt for your AI assistant.

### API Inventory — Know What Was Tested

API Intelligence results list discovered endpoints, methods, status codes, content types, auth hints, source, confidence, risk tags, and inferred parameters. This helps you audit both the attack surface and the scanner coverage behind each run.

### 📄 Export — Share the Report

One click exports a self-contained HTML report file — same data, same aesthetic, no server needed. Share it with your team or keep it for your records.

---

## What It Catches

### 🔐 Authentication — Extensive

| Check                     | What It Proves                                                    |
| ------------------------- | ----------------------------------------------------------------- |
| JWT tampering             | Modified token claims (`sub`, `role`, `exp`) accepted by server   |
| `alg:none` bypass         | Server accepts unsigned JWTs                                      |
| Token storage             | JWTs in localStorage instead of httpOnly cookies                  |
| Session fixation          | Session ID doesn't change after login                             |
| Brute force               | No rate limiting on login endpoint                                |
| Username enumeration      | Different error messages for "user not found" vs "wrong password" |
| Logout invalidation       | Old tokens still work after logout                                |
| Auth bypass               | Protected routes accessible without authentication                |
| OAuth state param         | Missing CSRF protection on OAuth flows                            |
| Re-auth for sensitive ops | Password/email change without current password                    |

### 💉 SQL Injection — Extensive

| Check                      | What It Proves                                                                   |
| -------------------------- | -------------------------------------------------------------------------------- |
| PostgREST filter injection | Malicious values in `.eq()`, `.or()`, `.like()` params accepted                  |
| RPC function injection     | SQL payloads in Supabase `rpc()` arguments executed                              |
| `?select=` manipulation    | Unauthorized columns/tables accessible via query string                          |
| Error-based injection      | SQL errors leak database structure                                               |
| Blind boolean injection    | Different responses for `AND 1=1` vs `AND 1=2` conditions                        |
| Time-based injection       | `pg_sleep()` payloads cause measurable response delays                           |
| ORM bypass                 | Prisma `$queryRawUnsafe`, Knex `.whereRaw()`, Sequelize `.literal()` exploitable |
| Input vector discovery     | Every form, URL param, JSON field, header, and cookie tested                     |
| Schema leakage             | Error responses reveal table names, columns, or DB version                       |

### 🛡️ Access Control

| Check            | What It Proves                                                                 |
| ---------------- | ------------------------------------------------------------------------------ |
| RLS bypass       | Supabase row-level security policies don't actually block unauthorized queries |
| Tier escalation  | Subscription level modified client-side and server accepted it                 |
| Bucket limits    | File uploads exceed plan limits without server rejection                       |
| Client tampering | Roles, permissions, or feature flags in localStorage trusted by server         |
| IDOR             | User A can access User B's data by swapping IDs                                |
| Path traversal   | File/path parameters expose local `.env` or OS file signatures                 |

### 🔍 Data Leakage

| Check             | What It Proves                                                       |
| ----------------- | -------------------------------------------------------------------- |
| Token exposure    | JWTs visible in URL params, network responses, or console output     |
| Key leakage       | Supabase service keys or API secrets in client-visible responses     |
| PII over-exposure | API responses returning more user data than the UI displays          |
| UUID exposure     | Internal IDs visible in devtools that shouldn't be client-accessible |
| Console logging   | Sensitive data printed to browser console                            |

### 🌐 Web Security

| Check                      | What It Proves                                                          |
| -------------------------- | ----------------------------------------------------------------------- |
| XSS (reflected/stored/DOM) | Script injection payloads execute in the browser                        |
| CORS misconfiguration      | Wildcard origins or credentials with `*` allowed                        |
| API exposure               | Protected endpoints accessible without auth                             |
| SSRF                       | URL-like parameters trigger server-side callback fetches                 |
| CSRF                       | Cookie-auth state changes accept cross-site requests without valid proof |
| GraphQL                    | Public introspection, unauth data queries, or missing depth guards       |
| Webhooks                   | Missing or invalid signature headers still process provider events       |
| WebSockets                 | Missing auth or untrusted Origins still complete socket handshakes       |
| Abuse protection probes    | Rotating email addresses test signup, contact, reset, magic-link, OTP, and verification flows with safe public defaults and balanced local defaults |
| Unsafe payloads            | SSTI markers evaluate or malformed parser inputs expose unsafe parsers   |
| File upload                | Dangerous extensions, MIME types, polyglots, or EICAR strings are stored |
| Mass assignment            | API accepts fields it shouldn't (role escalation via extra JSON fields) |
| Missing security headers   | No CSP, no `X-Frame-Options`, no `Strict-Transport-Security`            |

---

## Scanner Hardening

Phase 6 and later tightened the scanners around runtime proof instead of loose pattern matches. The goal is fewer false positives, clearer evidence, broader full-stack coverage, and findings that map directly to exploitable security issues.

| Area | Latest hardening |
| ---- | ---------------- |
| Auth bypass | Protected route and API findings now require unauthenticated access proof, not generic page text or fallback responses. |
| API exposure | Unauthenticated endpoint findings are gated on replay evidence and protected-resource signals. |
| Client tampering | Role, admin, permission, plan, and tier findings require structured API JSON proof that the server accepted the tampered value. |
| Tier escalation | Premium access findings require structured tier evidence from JSON fields such as `plan`, `tier`, or `subscription.tier`; Supabase RPC proof is parsed separately. |
| Bucket limits | Supabase storage URLs are parsed across public, signed, and list routes, with upload proof labels separated from discovery-only evidence. |
| Mass assignment | Findings require resource-write proof, record the accepted response field path, and suppress dry-run or preview echoes. |
| Data leakage | Service-role JWTs, JWT URLs, console tokens, and bulk real-email leaks carry proof-quality labels, with repeated console token logs deduped. |
| API key exposure | Known placeholders and public client keys are suppressed while real secret keys remain high-confidence findings. |
| CORS | Wildcard, reflected, null-origin, preflight, and credentialed CORS cases now receive clearer severity and proof labels. |
| Info disclosure | SPA fallback noise and unrelated route text are filtered out before reporting sensitive-path findings. |
| IDOR, SQLi, XSS, method tampering | Proof quality metadata was added or tightened so reports distinguish runtime exploit evidence from weaker probes. |
| Open redirect | Redirect-like query parameters are probed for actual external `Location` headers before reporting. |
| Path traversal | File-like query parameters are probed with traversal payloads and only reported when sensitive file signatures are returned. |
| SSRF | URL-like parameters are probed with a scanner-controlled local callback and only reported when the callback receives a server-side request. |
| CSRF | Cookie-authenticated unsafe requests are replayed with CSRF headers stripped and cross-site Origin/Referer, then require mutation success evidence before reporting. |
| GraphQL | Introspection, unauthenticated sensitive data, and bounded depth probes produce separate findings only when JSON proof is present. |
| Webhooks | Captured webhook deliveries are replayed with missing or invalid signature headers and only reported when processing evidence is returned. |
| WebSockets | Raw WebSocket upgrade probes report only when unauthenticated or untrusted-Origin handshakes return `101 Switching Protocols`. |
| Unsafe payloads | Harmless SSTI and malformed parser markers report only on evaluated output or known unsafe parser signatures. |
| File upload | Generic upload probes cover executable extensions, dangerous MIME types, SVG/HTML polyglots, and EICAR strings, reporting only on accepted/stored evidence. |
| API Intelligence | Endpoint inventory now feeds API exposure, rate-limit, abuse protection, mass assignment, IDOR, SSRF, path traversal, open redirect, and GraphQL scanners while preserving active proof requirements. |
| Login diagnostics | Browser login automation now handles blocking cookie/privacy banners, detects same-page session creation, and reports CSP script-blocking failures with the blocked script and directive. |

Current validation snapshot for this branch:

- `python -m pytest -q`: 801 passed, 4 skipped
- `python -m ruff check .`: passed
- Scanner exposure matrix: 31 registered scanners, 31 preset-visible scanners, no missing config/server metadata/module mappings
- Tracked privacy scan: no checked-in `.env`, run logs, result JSON, discovery memory, Graphify output, or local handoff memory

---

## Scan Stages

| Stage              | Scanners                                                                                                                                                 | When to Use                                  |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| **🔧 DEV**         | `data_leakage` · `auth_check` · `client_tampering` · `firebase_auth`                                                                                     | During development — quick feedback loop     |
| **SAFE LIVE**      | `data_leakage` · `api_key_exposure` · `cors_check` · `info_disclosure` · `open_redirect_check` · `websocket_check`                                      | Shared/live smoke scan with reduced side effects |
| **🚀 PRE-DEPLOY**  | Generic pre-deploy scanners plus all five Firebase scanners                                                                                              | Before going live — full audit               |
| **🌍 POST-DEPLOY** | Generic post-deploy scanners plus all five Firebase scanners                                                                                             | Against production — external attack surface |
| **FIREBASE**       | `firebase_firestore` · `firebase_rtdb` · `firebase_storage` · `firebase_auth` · `firebase_functions`                                                     | Focused Firebase stack audit                  |

---

## GitHub Actions Integration

Run vibe-iterator security scans directly from GitHub — no local setup required. Copy one file, add three secrets, and get downloadable HTML reports from the GitHub Actions UI.

### Quick Start

1. Copy `examples/github-actions/vibe-iterator-scan.yml` to `.github/workflows/` in your repo
2. Commit `vibe-iterator.config.yaml` to your repo root (see [Configuration](#configuration))
3. Add secrets in repo **Settings → Secrets and variables → Actions**:

| Secret | Required | Description |
|--------|----------|-------------|
| `VIBE_ITERATOR_TEST_EMAIL` | Yes | Test account email |
| `VIBE_ITERATOR_TEST_PASSWORD` | Yes | Test account password |
| `VIBE_ITERATOR_TEST_EMAIL_2` | No | Second account (privilege escalation tests) |
| `VIBE_ITERATOR_TEST_PASSWORD_2` | No | Second account password |

4. Go to **Actions tab → "vibe-iterator Security Scan" → Run workflow** → choose a stage
5. Download the HTML report from the run artifacts when complete

### When to Run It

Run this after adding a major feature (auth, Firebase, payments), before merging a security-sensitive branch, or any time you want to validate a specific attack surface — not on every commit.

### Reusable Workflow

Power users can call the template from their own pipelines:

```yaml
jobs:
  security-scan:
    uses: your-org/your-repo/.github/workflows/vibe-iterator-scan.yml@main
    with:
      stage: firebase
    secrets: inherit
```

This lets you insert a security gate at specific milestones (post-firebase-merge, pre-prod-deploy) without writing any scan orchestration yourself.

---

## Configuration

### `.env`

```bash
# ── Required ─────────────────────────────────────────────────────
VIBE_ITERATOR_TEST_EMAIL=test@yourapp.com     # dedicated test account
VIBE_ITERATOR_TEST_PASSWORD=your-test-password
VIBE_ITERATOR_TARGET=http://localhost:3000    # frontend URL — Selenium browses here

# ── Split-origin apps (frontend + backend on different ports/domains) ──
# Leave blank if your frontend and API share the same origin.
VIBE_ITERATOR_BACKEND_URL=http://localhost:4000   # scanners probe this directly

# ── Optional: Supabase (deeper RLS/bucket/tier scanning) ────────
VIBE_ITERATOR_SUPABASE_URL=https://xxx.supabase.co
VIBE_ITERATOR_SUPABASE_ANON_KEY=eyJ...

# ── Optional: second account (IDOR, cross-user RLS checks) ──────
VIBE_ITERATOR_TEST_EMAIL_2=test2@yourapp.com
VIBE_ITERATOR_TEST_PASSWORD_2=your-second-test-password

# ── Advanced ─────────────────────────────────────────────────────
VIBE_ITERATOR_PORT=3001                       # dashboard port (default: 3001)
```

**How `VIBE_ITERATOR_BACKEND_URL` works:**

| App setup | What to set |
|---|---|
| Next.js full-stack (one server) | Only `TARGET` — leave `BACKEND_URL` blank |
| Next.js frontend + Express/FastAPI backend | `TARGET` = frontend, `BACKEND_URL` = backend API |
| Production (Vercel + separate API domain) | `TARGET` = `https://www.yourapp.com`, `BACKEND_URL` = `https://api.yourapp.com` |

When `BACKEND_URL` is set, Vibe Iterator uses `TARGET` as the `Origin` header in API probes — so your backend's origin gate passes without disabling it.

### API Intelligence

API Intelligence builds a method-aware inventory of your app's API surface before scanners run. It combines browser network traffic, discovered routes, inferred hidden parameters, and bounded method checks so scanners can test endpoints that a normal crawl might miss.

| Mode | Behavior |
|---|---|
| `auto` | Public targets resolve to `safe`; localhost, private IPs, and `.local` targets resolve to `aggressive`. |
| `safe` | Uses observed API traffic and inferred parameters without route brute forcing. Best for production or shared environments. |
| `aggressive` | Adds bounded route/method probing and hidden parameter expansion. Best for local apps you own. |
| `off` | Disables API inventory generation and inventory-fed scanner expansion. |

Aggressive mode sends extra HTTP requests to candidate API routes and methods. Use it on localhost or isolated staging unless you have permission and rate-limit headroom on the target.

The dashboard exposes this as the **API Intelligence** selector. The results view and exported HTML report include an API Inventory with method, path, status codes, content types, auth hints, source, confidence, risk tags, and inferred parameters.

### Discovery Memory

The `discover` stage saves crawler output beside your config in `vibe-iterator.discovery-memory.json`. Entries are keyed by the normalized frontend/backend pair, for example:

```text
frontend=https://example-saas.test|backend=https://api.example-saas.test
frontend=http://localhost:3000|backend=http://localhost:4000
```

Later scans merge only the pages saved for the current pair. This prevents stale pages from one production app being tried against another app. To start over, delete `vibe-iterator.discovery-memory.json` and run `discover` again.

### Scan Trace And Audit Evidence

Vibe Iterator records a scan trace for tested checks, including findings, passed checks, skipped checks, inconclusive checks, and scanner errors. Trace entries explain the common exploit or probe that was attempted, the request/response evidence captured, the observed behavior, and the verdict.

The dashboard and exported HTML report include Passed Checks, API Intelligence Trace, Skipped/Inconclusive checks, and a Scan Trace Appendix with redacted JSON evidence. Recommendations are shown only for failed checks that produced findings.

### Diagnostic Logs

Each scan run writes a local diagnostic log under `logs/` with a timestamped filename like `scan-20260617-120000-abc123.log`. The file records scan lifecycle events, crawler page steps, scanner start/finish/error events, findings, trace events, and `vibe_iterator.*` Python logger output with scanner or component attribution.

Sensitive values such as passwords, bearer tokens, cookies, API keys, and emails are redacted before they are written. Review logs before sharing them in a bug report, especially if your target app returns sensitive evidence in response bodies.

### `vibe-iterator.config.yaml`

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
  mode: auto # auto | off | safe | balanced | aggressive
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

pages:
  - /
  - /login
  - /dashboard
  - /profile
  - /settings
  - /upload

stages:
  dev:
    scanners: [data_leakage, auth_check, client_tampering, firebase_auth]
  safe-live:
    scanners: [data_leakage, api_key_exposure, cors_check, info_disclosure, open_redirect_check, websocket_check]
  pre-deploy:
    scanners:
      [
        data_leakage,
        auth_check,
        client_tampering,
        rls_bypass,
        tier_escalation,
        bucket_limits,
        sql_injection,
        xss_check,
        api_exposure,
        mass_assignment,
        info_disclosure,
        idor_check,
        http_method_tampering,
        rate_limit_check,
        abuse_rate_limit_check,
        open_redirect_check,
        path_traversal_check,
        ssrf_check,
        csrf_check,
        graphql_check,
        webhook_check,
        websocket_check,
        unsafe_payload_check,
        file_upload_check,
        firebase_firestore,
        firebase_rtdb,
        firebase_storage,
        firebase_auth,
        firebase_functions,
      ]
  post-deploy:
    scanners:
      [
        cors_check,
        data_leakage,
        auth_check,
        api_exposure,
        api_key_exposure,
        bucket_limits,
        sql_injection,
        mass_assignment,
        info_disclosure,
        idor_check,
        http_method_tampering,
        rate_limit_check,
        abuse_rate_limit_check,
        firebase_firestore,
        firebase_rtdb,
        firebase_storage,
        firebase_auth,
        firebase_functions,
      ]
  all:
    scanners:
      [
        data_leakage,
        rls_bypass,
        tier_escalation,
        bucket_limits,
        auth_check,
        client_tampering,
        sql_injection,
        cors_check,
        xss_check,
        api_exposure,
        api_key_exposure,
        mass_assignment,
        info_disclosure,
        idor_check,
        http_method_tampering,
        rate_limit_check,
        abuse_rate_limit_check,
        open_redirect_check,
        path_traversal_check,
        ssrf_check,
        csrf_check,
        graphql_check,
        webhook_check,
        websocket_check,
        unsafe_payload_check,
        file_upload_check,
        firebase_firestore,
        firebase_rtdb,
        firebase_storage,
        firebase_auth,
        firebase_functions,
      ]
  firebase:
    scanners:
      [
        firebase_firestore,
        firebase_rtdb,
        firebase_storage,
        firebase_auth,
        firebase_functions,
      ]

stack:
  backend: supabase # supabase | firebase | custom
  auth: supabase-auth
  storage: supabase
```

`abuse_rate_limit` controls mutating abuse probes. `auto` uses safe mode on public targets and balanced mode on localhost/private targets. Even safe mode can trigger emails, create test accounts, or submit messages if the app accepts the requests, so use the dashboard toggle or set `mode: off` when you only want read-only coverage.

---

## The Fix Prompt

Every finding includes a ready-to-paste prompt for your AI assistant. Example:

```
I found a security vulnerability in my Supabase app.

VULNERABILITY: Subscription tier escalation — the server accepted a
client-modified subscription tier without server-side validation.

EVIDENCE:
- Original tier in localStorage: "free"
- Modified tier to: "premium"
- Attempted premium-only action: upload file > 10MB
- Server response: 200 OK (should have been 403)

MY STACK: Supabase, Next.js, PostgreSQL

FIX THIS: Ensure the subscription tier is always validated server-side
by checking the user's actual tier in the database before allowing
tier-gated actions. Never trust client-side tier values. Show me the
code changes needed.
```

Just paste it into Claude, ChatGPT, Copilot, or whatever AI you used to build the app. It has everything the AI needs to fix the issue.

---

## How It's Different

|              | Static Scanners            | **Vibe Iterator**                                      |
| ------------ | -------------------------- | ------------------------------------------------------ |
| **Method**   | Reads your source code     | Runs your app in a real browser                        |
| **Proof**    | "This pattern looks risky" | "I just exploited it — here's the HTTP proof"          |
| **Supabase** | Checks RLS syntax          | Actually queries through RLS and proves bypass         |
| **Auth**     | Flags `jwt.decode()` calls | Sends tampered JWTs and proves the server accepts them |
| **Output**   | Code annotations           | Live dashboard + exportable report + LLM fix prompts   |
| **Audience** | Security engineers         | Anyone who built an app with AI                        |

**Pairs perfectly with [raroque/vibe-security-skill](https://github.com/raroque/vibe-security-skill)** — Raroque's skill scans your code for risky patterns. Vibe Iterator proves which of those patterns are actually exploitable at runtime. Static + runtime = full coverage.

---

## Tech Stack

- **Python 3.11+** — scan engine and CLI
- **Selenium 4 + Chrome DevTools Protocol** — browser automation and network/console/storage inspection
- **FastAPI + WebSockets** — live dashboard server
- **Vanilla HTML/CSS/JS** — hacker-themed dashboard (no Node.js, no build step)
- **Jinja2** — exportable HTML report generation
- **Click** — CLI interface

**Install requirement:** `pip install vibe-iterator` — that's it. No npm. No Docker. No build step.

---

## 🔒 Privacy & Security

**Vibe Iterator runs 100% on your machine. Nothing leaves localhost.**

- **No cloud services** — the entire tool runs locally. No external APIs, no telemetry, no analytics, no phone-home
- **No data transmission** — your `.env` credentials, scan results, findings, and evidence never leave your computer
- **Dashboard is local-only** — the GUI on `localhost:3001` binds to `127.0.0.1`, not `0.0.0.0`. It's not accessible from your network
- **No accounts required** — you don't sign up for anything. There's no Vibe Iterator account, no API key, no license server
- **Your `.env` stays private** — the `.env` file is in `.gitignore` by default. The `.env.example` ships with placeholder values, never real credentials
- **Diagnostic logs are local:** per-run logs are written under `logs/`, ignored by git, and redacted for common secrets
- **Exported reports may contain sensitive data** — the HTML report includes raw evidence (request/response pairs, tokens, etc.). Treat it like you'd treat a security audit document — don't share it publicly

**Use dedicated test accounts.** Don't point Vibe Iterator at production with real user credentials. Create test accounts specifically for security scanning.

---

## Contributing

Contributions are very welcome! Whether it's a new scanner, a vulnerability pattern you've seen AI assistants introduce, or a dashboard improvement — open a PR.

### Adding a Scanner

1. Create `vibe_iterator/scanners/your_scanner.py`
2. Extend `BaseScanner`, implement `run()`
3. Return `Finding` objects with evidence and LLM prompts
4. Add the scanner name to the stage config

See `docs/ADDING_SCANNERS.md` for the full guide.

Scanner documentation coverage is enforced by `docs/SCANNER_COVERAGE.md` and `python scripts/check_scanner_exposure.py`. New scanners must be registered, exposed in presets/dashboard metadata, and documented in that coverage map before the scanner exposure gate passes.

---

## Status

> **v0.1.0 -- API Intelligence, scan trace evidence, smarter target-scoped crawler, abuse protection probes, and per-run diagnostic logs complete. 801 tests passing, 4 skipped.**

| Phase | What                                                                                                   | Status  |
| ----- | ------------------------------------------------------------------------------------------------------ | ------- |
| 1     | Foundation — config, CLI, browser/crawler, listeners, base scanner                                     | ✅ Done |
| 2     | Scan engine + core scanners (auth, SQL injection, RLS, tiers, buckets, client tampering, data leakage) | ✅ Done |
| 3     | Live hacker-themed dashboard (FastAPI + WebSocket + GUI)                                               | ✅ Done |
| 4     | Exportable HTML reports + extended scanners (XSS, CORS, API exposure)                                  | ✅ Done |
| 5     | Polish, finding deep-dive, CLI flags, PyPI packaging                                                   | ✅ Done |
| 6     | False positive hardening, split-origin support, proof quality gates, CI/CD integration                 | ✅ Done |
| 7B    | Verification depth: Firebase coverage, edge fixtures, opt-in Selenium/CDP e2e matrix                  | ✅ Done |
| 8     | Expanded exploit-family coverage: SSRF, traversal, CSRF, GraphQL, webhooks, WebSockets, unsafe payloads, file upload | ✅ Done |
| 9     | API Intelligence Foundation, inventory-fed scanners, safe/aggressive discovery controls, login diagnostics | ✅ Done |
| 10    | Scan trace evidence, detailed audit reporting, target-scoped discovery memory, smarter crawler route coverage | ✅ Done |
| 11    | Release cleanup: manual page overrides, diagnostic logs, public docs refresh, local artifact privacy hardening | ✅ Done |

---

## Roadmap

- [x] Core architecture + scan engine
- [x] Supabase-focused scanners (RLS, tiers, buckets)
- [x] Extensive SQL injection scanner (PostgREST, ORM bypass, blind injection)
- [x] Extensive auth scanner (tokens, sessions, brute force, OAuth)
- [x] Live hacker-themed dashboard with real-time WebSocket streaming
- [x] Exportable self-contained HTML report with LLM prompts
- [x] CORS, XSS, and API exposure scanners
- [x] Finding deep-dive with variant LLM prompts (Claude / ChatGPT / Copilot)
- [x] Cross-scan comparison (new / resolved / unchanged findings)
- [x] Firebase scanner module
- [x] Automatic endpoint discovery / spidering
- [x] CI/CD integration (GitHub Actions)
- [x] Scanner marketplace (community-contributed scanners)
- [x] Team reports and historical comparison
- [x] Phase 7B verification depth: Firebase helper coverage, edge fixtures, opt-in Selenium/CDP e2e matrix
- [x] Phase 8 exploit-family expansion: SSRF, traversal, CSRF, GraphQL, webhooks, WebSockets, unsafe payloads, generic file upload
- [x] API Intelligence Foundation: endpoint inventory, method-aware discovery, hidden parameter inference, dashboard/report inventory
- [x] Inventory-fed scanners: discovered endpoints and parameters expand runtime checks without weakening proof gates
- [x] Login diagnostics: consent-banner recovery, same-route auth-state detection, CSP script-blocking explanations
- [x] Scan trace evidence: tested checks, passed checks, skipped/inconclusive checks, and request/response proof in dashboard/report output
- [x] Smarter crawler memory: frontend/backend-pair scoped discovery memory, SPA route hints, form actions, and bounded JS-route recrawl
- [x] Manual crawl page overrides and pre-run page list visibility
- [x] Per-run diagnostic logs with redaction and local-only ignore coverage
- [x] Public release cleanup: neutral docs/test examples and no tracked local run artifacts

---

## Acknowledgments

- **[Chris Raroque](https://github.com/raroque)** ([@raroque](https://twitter.com/raroque)) — His [vibe-security-skill](https://github.com/raroque/vibe-security-skill) and [Supabase security video](https://youtu.be/tK4NQtzfZbM) were the direct inspiration for this project. Vibe Iterator complements his static scanning approach with runtime proof.
- **[Snyk](https://snyk.io)** — Their [article on Claude security skills](https://snyk.io/articles/top-claude-skills-cybersecurity-hacking-vulnerability-scanning/) helped shape the testing methodology.
- **[SecSkills](https://github.com/trilwu/secskills)** — The `web-app-security` and `api-security-testing` skill methodologies informed our scanner design.

---

## License

Vibe Iterator is available under the **MIT License**. See [LICENSE](LICENSE) for details.

---

<p align="center">
  <strong>You vibe coded it. Now make sure it's not vibrating with vulnerabilities.</strong>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/⚡-vibe--iterator-ff0040.svg?style=for-the-badge" alt="Vibe Iterator"></a>
</p>
