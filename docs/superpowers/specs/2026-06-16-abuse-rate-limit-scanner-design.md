# Abuse Rate Limit Scanner Design

## Goal

Add a focused runtime scanner that checks whether account creation, contact, lead, waitlist, password reset, magic link, and verification flows can be abused by changing the submitted email address on each attempt. The scanner should prove whether the app limits abuse by client, route, IP-like context, session, or device signal instead of trusting per-email limits only.

The product outcome is simple: Vibe Iterator should be able to tell a builder, "We tried the common abuse pattern where an attacker rotates emails. Your app accepted it," or, "Your app throttled or challenged it."

## Why This Is Separate From `rate_limit_check`

`rate_limit_check` is a burst scanner for auth-sensitive endpoints. It mostly sends a fixed probe body and checks for missing throttling, lockout behavior, and missing `Retry-After`.

This new scanner tests workflow abuse. The core behavior is not "ten bad passwords." It is "many unique identities or sender emails from the same scanner client." That covers:

- Bulk account creation with rotating emails.
- Contact or lead-form spam with rotating sender emails.
- Password reset, magic-link, OTP, or verification resend abuse against many emails.
- Immediate post-signup access before email verification.

Keeping this separate makes the reports clearer and keeps `rate_limit_check` from becoming a catch-all.

## Scanner Name

`abuse_rate_limit_check`

Category: `Abuse Prevention`

Stages:

- `pre-deploy`
- `post-deploy`
- `all`

Not included in `safe-live` by default unless safe mode is explicitly enabled for it in the dashboard. This scanner can create test accounts or submit test messages, so it needs clear user control.

Stacks:

- `any`

State:

- Mutates state in balanced and aggressive modes.
- Low-noise but still active in safe mode.

Risk:

- `high` metadata because it can submit forms and trigger email workflows.

## Product Controls

Add an **Abuse Protection Probes** control to the dashboard scan options.

Modes:

### Off

Do not run abuse workflow probes.

### Safe

Use for public or production domains when the user wants a low-noise check.

Behavior:

- Maximum 2 attempts per endpoint.
- Only uses endpoints with strong route evidence from API Intelligence or observed browser traffic.
- Uses scanner-generated test emails.
- Records passed, failed, skipped, and inconclusive trace entries.
- Avoids broad wordlist probing.
- Does not test unauthenticated contact forms unless the endpoint was observed during the crawl or is already confirmed by API Intelligence.

### Balanced

Default for localhost and local-network targets.

Behavior:

- Maximum 5 attempts per endpoint.
- Uses observed endpoints, confirmed inventory endpoints, and a small common route set.
- Tests signup, contact, waitlist, reset, magic-link, OTP, and resend-verification groups.
- Attempts post-signup verification-gate proof when a signup appears accepted.

### Aggressive

Opt-in only.

Behavior:

- Maximum 10 or more attempts per endpoint, capped by config.
- Enables broader endpoint candidates.
- Tests more payload shapes.
- Captures longer request and response traces.
- May create multiple test accounts or submit multiple test contact messages.

Dashboard warning copy:

> Tests whether signup, contact, reset, and email-sending endpoints can be abused by changing email addresses. Aggressive mode may create test accounts or send test form submissions. Use it only on apps you own or have permission to test.

## Configuration

Extend runtime config with an abuse probe config object:

```yaml
abuse_rate_limit:
  mode: safe              # off | safe | balanced | aggressive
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

Runtime defaults:

- Public HTTP(S) targets default to `safe`.
- `localhost`, `127.0.0.1`, `::1`, and private network targets default to `balanced`.
- The dashboard can override the mode per run.
- CLI users can override through config and future CLI flags.

## Endpoint Discovery

Use the existing API Intelligence foundation first.

Sources:

- API Inventory endpoints with `auth`, `state_changing`, `contact`, `email`, `lead`, `signup`, or similar risk tags.
- Browser network requests captured during crawl.
- Forms discovered by Selenium, including form action, method, input names, button text, and page URL.
- Small built-in route candidates, gated by active route proof.

Candidate groups:

### Signup

Common paths:

- `/api/auth/signup`
- `/api/auth/register`
- `/api/register`
- `/api/signup`
- `/auth/signup`
- `/auth/register`

Signals:

- Path contains `signup`, `sign-up`, `register`, `account`, or `create-user`.
- Body fields include `email` plus `password`, `name`, or `confirmPassword`.
- Response mentions account creation, verification, login, registered, or created.

### Contact And Lead Forms

Common paths:

- `/api/contact`
- `/api/contact-us`
- `/api/support`
- `/api/lead`
- `/api/leads`
- `/api/waitlist`
- `/api/newsletter`

Signals:

- Path or page contains contact, support, lead, waitlist, newsletter, demo, quote, or message.
- Body fields include `email` plus `message`, `name`, `phone`, `company`, or `subject`.
- Response says sent, submitted, received, queued, success, or thank you.

### Reset, Magic Link, OTP, And Verification

Common paths:

- `/api/auth/forgot-password`
- `/api/auth/reset-password`
- `/api/auth/magic-link`
- `/api/auth/otp`
- `/api/auth/resend`
- `/api/auth/verify`
- `/api/auth/resend-verification`

Signals:

- Path contains reset, forgot, magic, otp, verify, verification, or resend.
- Response references email delivery, link sent, OTP, code, verification, or cooldown.

## Payload Strategy

Generate unique, harmless emails for each attempt:

```text
vi-abuse-{run_id}-{flow}-{attempt}@vibe-iterator-test.invalid
```

If the app rejects `.invalid`, optionally allow user-configured domains:

```yaml
abuse_rate_limit:
  probe_email_domain: example.test
```

Never use the configured real test login email as a rotating target. That avoids account lockout and noisy reset email delivery to the user's inbox.

Payload shapes should be derived from observed forms and requests when available. If no observed body exists, use conservative defaults:

Signup:

```json
{
  "email": "vi-abuse-redacted-1@vibe-iterator-test.invalid",
  "password": "VI_Abuse_Probe_12345!",
  "name": "Vibe Iterator Abuse Probe"
}
```

Contact:

```json
{
  "email": "vi-abuse-redacted-1@vibe-iterator-test.invalid",
  "name": "Vibe Iterator Probe",
  "message": "Security test message generated by Vibe Iterator with permission from the site owner."
}
```

Reset or magic link:

```json
{
  "email": "vi-abuse-redacted-1@vibe-iterator-test.invalid"
}
```

The scanner should preserve non-sensitive required fields from observed payloads when doing so is safe.

## Classification

### Passed

The endpoint shows clear abuse protection:

- HTTP `429`.
- `Retry-After` header.
- A cooldown message.
- CAPTCHA or bot challenge.
- A verification wall after signup.
- A consistent generic response that does not trigger account creation or email-sending proof.
- Rejection of disposable or scanner-generated domains with a clear policy response.

### Failed

The scanner sends enough unique-email attempts for the selected mode and the endpoint accepts them without a throttle or challenge.

Examples:

- 5 signup attempts accepted in balanced mode.
- 5 contact form submissions accepted from the same scanner client while the email changes each time.
- 5 reset or magic-link attempts accepted for different emails without cooldown.
- Signup succeeds and the created account can access authenticated app pages before verification.

### Inconclusive

Use this when the route exists but proof is not strong enough:

- Responses are ambiguous.
- The endpoint accepts a request but does not prove a message was sent or account was created.
- Requests time out or fail intermittently.
- The app requires dynamic CSRF or anti-bot tokens the scanner cannot safely replay.

### Skipped

Use this when:

- Mode is `off`.
- No matching endpoints were found.
- Safe mode excludes a candidate because route proof is weak.
- Required payload fields cannot be inferred safely.

## Findings

Finding titles:

- `Signup flow accepts rotating emails without abuse throttling`
- `Contact form accepts rotating sender emails without abuse throttling`
- `Password reset accepts rotating emails without abuse throttling`
- `Magic link or OTP flow accepts rotating emails without abuse throttling`
- `New signup can access authenticated areas before email verification`

Evidence fields:

```json
{
  "proof_quality": "rotating_email_abuse_accepted",
  "abuse_flow": "signup_flood",
  "mode": "balanced",
  "endpoint": "POST /api/auth/signup",
  "attempts_sent": 5,
  "unique_emails_used": 5,
  "accepted_attempts": 5,
  "throttle_detected": false,
  "challenge_detected": false,
  "retry_after_seen": null,
  "sample_request": {
    "method": "POST",
    "url": "https://api.example.com/api/auth/signup",
    "json_shape": ["email", "password", "name"]
  },
  "sample_response": {
    "status": 200,
    "json": {
      "success": true
    }
  },
  "attempts": [
    {
      "attempt": 1,
      "email": "vi-abuse-redacted-1@vibe-iterator-test.invalid",
      "status": 200,
      "response_excerpt": "{\"success\":true}"
    }
  ]
}
```

Redaction:

- Redact full emails in dashboard cards by default.
- Keep enough structure to prove uniqueness.
- Redact tokens, cookies, session IDs, and provider keys from captured responses.

## Trace Reporting

Every checked endpoint should create a trace event, even when it passes or skips.

Trace fields:

- `scanner`: `abuse_rate_limit_check`
- `check_family`: `Abuse Prevention`
- `check_name`: flow-specific label
- `target`: method and normalized path
- `security_expectation`: route should throttle or challenge rotating-email abuse
- `common_exploit`: automated signup/contact/reset abuse by rotating email addresses
- `actions`: one per attempt
- `observed_behavior`: plain-language result
- `verdict_reason`: why it passed, failed, skipped, or stayed inconclusive
- `recommendation`: present only for failed checks

Failed recommendation example:

> We sent 5 signup attempts from the same scanner client using 5 different email addresses. The app accepted all 5 without throttling or challenge. Add IP, device, route, and session based throttling. Do not rely only on email-based limits because attackers can rotate emails.

Passed result example:

> We changed the email on each attempt and the app returned HTTP 429 on attempt 3 with `Retry-After`. This suggests route-level throttling is working.

## Email Verification Gate Check

When signup appears accepted and the scanner can infer a session or login state, it should check whether the new account can access authenticated routes before verification.

Proof paths:

- Signup response returns session/token and protected API request succeeds.
- Browser is redirected into an authenticated app area immediately after signup.
- Existing protected route probes return authenticated data for the new account.

Do not report solely because an app sends a verification email. Report only when the account is usable before verification in a way that matters.

Severity:

- Medium when unverified accounts can enter normal user areas.
- High when unverified accounts can create data, invite users, start trials, consume paid resources, or send messages.

## Safety Rules

- Never run aggressive mode unless the user explicitly enables it.
- Never use the user's real configured login email as a rotating probe email.
- Never bypass CAPTCHA or anti-bot systems. Detect them and classify as passed or inconclusive.
- Respect scanner pacing through `scan_timing.between_active_probes_ms`.
- Cap endpoints and attempts per run.
- Prefer API Intelligence confirmed endpoints over guessing.
- Do not report weak route echoes or generic catch-all responses as proof.
- Do not treat mere `200 OK` as accepted unless the response body, redirect, or follow-up behavior suggests the workflow accepted the submission.

## Integration Points

Files likely to change during implementation:

- `vibe_iterator/scanners/abuse_rate_limit_check.py`
- `vibe_iterator/config.py`
- `vibe_iterator/engine/runner.py`
- `vibe_iterator/server/routes.py`
- `vibe_iterator/server/static/index.html`
- `vibe_iterator/server/static/js/app.js`
- `vibe_iterator/server/static/css/dashboard.css`
- `docs/CONFIG.md`
- `docs/SCANNERS.md`
- `docs/SCANNER_COVERAGE.md`
- `README.md`
- `tests/test_config.py`
- `tests/test_server/test_routes.py`
- `tests/test_server/test_frontend_static_contracts.py`
- `tests/test_scanners/test_abuse_rate_limit_check.py`
- `tests/test_scanners/test_abuse_rate_limit_check_proof.py`

API Intelligence follow-up:

- Add or reuse risk tags for `contact`, `lead`, `waitlist`, `email_sending`, `signup`, `reset`, `magic_link`, and `verification`.
- Feed those tags into this scanner.

## Testing Strategy

Unit tests:

- Scanner metadata is correct.
- Safe, balanced, aggressive, and off modes choose the right attempt counts.
- Public targets default to safe.
- Localhost and private network targets default to balanced.
- Unique emails are generated per attempt.
- Contact/signup/reset/verification endpoint classification works from inventory and observed requests.
- Weak route echo responses are skipped.
- `429` with `Retry-After` is passed.
- Accepted rotating-email attempts produce findings.
- CAPTCHA/challenge/cooldown responses do not produce findings.
- Trace events are recorded for failed, passed, skipped, and inconclusive checks.

Proof tests:

- Vulnerable fixture accepts rotating signup emails and produces a finding.
- Hardened fixture rate limits rotating signup emails and produces no finding.
- Vulnerable fixture accepts rotating contact submissions and produces a finding.
- Hardened fixture throttles contact submissions and produces no finding.
- Fixture with verification gate passes.
- Fixture that grants protected access before verification produces a finding.

Exposure gate:

- Add the scanner to `_SCANNER_MODULE_MAP`.
- Add scanner metadata to `_SCANNER_META`.
- Add it to default stage presets.
- Add dashboard checkbox/control metadata.
- Add documentation coverage to `docs/SCANNER_COVERAGE.md`.
- Keep `python scripts/check_scanner_exposure.py` passing.

Verification commands:

```powershell
python -m pytest tests/test_scanners/test_abuse_rate_limit_check.py -q
python -m pytest tests/test_scanners/test_abuse_rate_limit_check_proof.py -q
python -m pytest tests/test_config.py tests/test_server/test_routes.py tests/test_server/test_frontend_static_contracts.py -q
python scripts\check_scanner_exposure.py
python -m pytest -q
python -m ruff check .
```

## Non-Goals

- Do not build a general spam engine.
- Do not bypass CAPTCHA or bot defenses.
- Do not require a real email inbox.
- Do not verify whether outbound emails actually arrived unless a future user-configured mailbox integration exists.
- Do not merge this into `rate_limit_check`; keep workflow abuse separate.

## Open Implementation Notes

- The scanner should share helper logic with `rate_limit_check` where useful, but it should keep its own finding titles and trace language.
- API Inventory may need new risk tags so contact and lead endpoints are not treated as generic POSTs.
- The dashboard control should make the scanner mode obvious before the scan starts.
- Report output should show both failed and passed checks so builders can see that rotating-email abuse was actually tested.
