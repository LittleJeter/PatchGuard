# PatchGuard Pro

Consumer vulnerability scanner. Tauri 2 + React 19.

## Build commands
- Dev: `npm run tauri dev`
- Build: `npm run tauri build`
- Proxy dev: `cd patchguard-proxy && wrangler dev`
- Rust tests: `cargo test --manifest-path src-tauri/Cargo.toml`

## Key files
- `src/App.jsx` — main React app, all tabs
- `src-tauri/src/lib.rs` — all Rust commands
- `src/hooks/useStorage.js` — Tauri invoke wrappers
- `src/components/` — Onboarding, Settings, History
- `patchguard-proxy/src/worker.js` — Cloudflare Worker AI proxy

## Security rules (never change these)
- `validate_package_id()` must run before every winget/brew exec
- `validate_url()` must run before every OS shell open
- AI calls must go through the proxy, never direct to Anthropic
- Stdout from winget/brew is capped at 4096 chars
- `--disable-interactivity` on all winget calls
- No fallback app token — a build without `VITE_APP_TOKEN` disables AI, never ships a default
- Credentials only go to an HTTPS proxy (localhost allowed in dev only)
- Fonts/assets are self-hosted: no external CDN requests at runtime
- Prod CSP must not include localhost; dev-only origins go in `devCsp`
- Worker allows `tauri://` origins only unless `ALLOW_DEV_ORIGINS=true`

## Gotchas
- **cisa.gov sends no CORS header** — the KEV catalog MUST be fetched in Rust
  (`fetch_kev_catalog`), never via `fetch()` from the webview. A webview fetch
  fails silently and makes every app look "not actively exploited".
- NVD limits unauthenticated callers to ~5 req/30s; `fetchCVEs` paces + caches
  (12h) and reports throttling as an error rather than an empty "SAFE" result.

## Design (light & consumer-friendly)
- Severity: `--crit:#DC2626`, `--high:#EA580C`, `--med:#CA8A04`, `--low:#0284C7`, `--safe:#16A34A`
- Accent (brand): `#7c6ff7` violet — buttons use gradient `#8b7dff→#6d5ef0`; accent text `#6D28D9`
- Text: `#0F172A` primary · `#475569` muted · `#64748B` hint/labels
- Fonts: Nunito Sans (UI, rounded/friendly) + JetBrains Mono (CVE IDs/versions)
- Background: `#F5F7FB` / surface (cards): `#FFFFFF` / borders: `rgba(15,23,42,0.1)`
