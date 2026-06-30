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

## Design
- Colors: `--crit:#ff8f8f`, `--high:#ffb866`, `--med:#ffe080`, `--low:#7dd8f5`, `--safe:#7fffc4`
- Fonts: Inter (UI) + JetBrains Mono (data/code)
- Background: `#0e0e18` / surface: `#14141f`
