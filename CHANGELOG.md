# Changelog

## v0.1.0 - 2026-06-19

First public-ready GitHub release of Vibe Iterator.

### Highlights

- Runtime security testing dashboard on `localhost:3001` with live scan progress, findings, API inventory, trace evidence, and exportable HTML reports.
- 31 scanner presets wired through the dashboard and config system, covering auth, access control, injection, API exposure, data leakage, Firebase, SSRF, CSRF, GraphQL, webhooks, WebSockets, unsafe payloads, file upload, and abuse protection probes.
- API Intelligence Foundation with endpoint inventory, method-aware discovery, hidden parameter inference, safe/aggressive controls, and inventory-fed scanner expansion.
- Smarter crawler coverage with DOM route discovery, target-scoped discovery memory, manual page overrides, and a pre-run page list.
- Detailed scan trace evidence for passed checks, failed checks, skipped checks, inconclusive checks, scanner errors, and API Intelligence decisions.
- Per-run diagnostic logs under `logs/` with timestamps, scanner/component attribution, and redaction for common secrets.
- False-positive hardening across scanner families using runtime proof, structured evidence, replay evidence, callback proof, or protocol handshakes instead of weak text matches.

### Privacy And Release Hygiene

- `.env`, logs, result JSON, discovery memory, Graphify output, screenshots, and local handoff files are ignored by default.
- Personal app domains were removed from tracked docs/tests and replaced with neutral `.test` examples.
- Local-only `memory.md` was removed from tracked files.

### Verification

- `python -m pytest -q`: 801 passed, 4 skipped
- `python -m ruff check .`: passed
- `python scripts/check_scanner_exposure.py`: 31 registered scanners, 31 preset-visible scanners, no missing docs/config/server metadata/module mappings
- Tracked privacy scan: no checked-in `.env`, run logs, result JSON, discovery memory, Graphify output, or local handoff memory

### Notes For Testers

- Use dedicated test accounts. Do not scan production with real user credentials.
- For public/live domains, API Intelligence defaults to safe behavior. Localhost/private targets can use aggressive mode when you own the app and have rate-limit headroom.
- Diagnostic logs are local and redacted for common secrets, but exported reports and scan evidence can still contain sensitive application data. Review before sharing.
