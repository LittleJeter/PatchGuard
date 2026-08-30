# PatchGuard Pro

Consumer vulnerability scanner. Tauri 2 + React 19.

## Build commands
- Dev: `npm run tauri dev`
- Build: `npm run tauri build`
- Proxy dev: `cd patchguard-proxy && wrangler dev --env dev`
- Rust tests: `cargo test --manifest-path src-tauri/Cargo.toml`

## Key files
- `src/App.jsx` — main React app, all tabs
- `src-tauri/src/lib.rs` — all Rust commands
- `src/hooks/useStorage.js` — Tauri invoke wrappers
- `src/components/` — Onboarding, Settings, History
- `patchguard-proxy/src/worker.js` — Cloudflare Worker AI proxy

## Security rules (never change these)
- `validate_package_id()` must run before every winget/brew exec, and an ID may
  never start with `-` (it would be read as a flag, not a package)
- `validate_url()` must run before any URL reaches the OS opener
- **No shell on any exec path.** Never `cmd /C start` — cmd.exe re-parses its
  arguments, so a URL containing `&` becomes a second command. Windows uses
  `rundll32 url.dll,FileProtocolHandler`; every other exec is a direct
  `Command` call with argv passed as data
- AI calls must go through the proxy, never direct to Anthropic
- Stdout from winget/brew is capped at 4096 chars
- `--disable-interactivity` on all winget calls
- No fallback app token — a build without `VITE_APP_TOKEN` disables AI, never ships a default
- Credentials only go to an HTTPS proxy (localhost allowed in dev only)
- Fonts/assets are self-hosted: no external CDN requests at runtime
- Prod CSP: no localhost, no `'unsafe-inline'` in `script-src`, and no wildcard
  proxy origin. Dev-only origins go in `devCsp`
- The Worker's *default* vars are the safe ones (`ALLOW_DEV_ORIGINS = "false"`),
  so a bare `wrangler deploy` can't ship the permissive config; localhost
  origins live in `[env.dev]`
- The Worker fails closed: a missing `RATE_LIMIT_KV` binding refuses traffic in
  production rather than proxying an unmetered API key
- Don't collect or display hostname/username — they routinely carry the owner's
  real name into screenshots and bug reports

## Truthfulness rules (a security tool must not reassure without evidence)
- An absence of data is never rendered as an assurance. Nothing scanned shows
  "NOT SCANNED", not a green "SECURE 0"; a failed KEV load shows "unavailable",
  not "0 exploited"; a throttled NVD lookup stores no result at all
- Status panels describe *this build*: a build with no AI proxy says "Not
  configured" rather than "Secure proxy", and a build with no release repo says
  so instead of "you're up to date"
- Settings only expose toggles that are actually wired to behaviour

## Gotchas
- **cisa.gov sends no CORS header** — the KEV catalog MUST be fetched in Rust
  (`fetch_kev_catalog`), never via `fetch()` from the webview. A webview fetch
  fails silently and makes every app look "not actively exploited".
- NVD limits unauthenticated callers to ~5 req/30s; `fetchCVEs` paces + caches
  (12h) and reports throttling as an error rather than an empty "SAFE" result.
- **History is one row per completed scan *run*.** `save_scan_results` takes
  `append_history`; the frontend passes `false` on every per-app save and `true`
  once at the end. Appending on every save made a 30-app scan write 30 rows and
  roll the whole 30-entry history off in one pass.
- Only one background-scan timer may exist. `spawn_scheduler` bumps `SCHED_GEN`
  and stale threads retire, so changing the interval replaces the timer instead
  of stacking another one.

## Design (light & consumer-friendly)
- Severity: `--crit:#DC2626`, `--high:#EA580C`, `--med:#CA8A04`, `--low:#0284C7`, `--safe:#16A34A`
- Accent (brand): `#7c6ff7` violet — buttons use gradient `#8b7dff→#6d5ef0`; accent text `#6D28D9`
- Text: `#0F172A` primary · `#475569` muted · `#64748B` hint/labels
- Fonts: Nunito Sans (UI, rounded/friendly) + JetBrains Mono (CVE IDs/versions)
- Background: `#F5F7FB` / surface (cards): `#FFFFFF` / borders: `rgba(15,23,42,0.1)`
