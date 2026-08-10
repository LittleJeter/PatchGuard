# PatchGuard Pro

**A desktop vulnerability scanner for non-technical users.** It inventories the software installed on your machine, checks each app against the NIST NVD and CISA's Known Exploited Vulnerabilities catalog, explains the risk in plain English, and patches it with one click.

Built with Tauri 2 (Rust backend) + React 19. Windows and macOS.

![Dashboard](docs/screenshots/dashboard.png)

---

## Why this project

Most vulnerability scanners are built for security teams. They assume you know what a CVE is, that CVSS 9.8 is worse than 7.2, and that "actively exploited" means drop everything. My parents don't know any of that — and they're the people running six-month-old Chrome installs.

The engineering problem that follows from that goal is **trust**: a consumer tool that cries wolf gets muted, and a consumer tool that misses a real exposure is worse than nothing. Most of the work below is about making the output trustworthy in both directions.

---

## Security engineering highlights

### 1. Command-injection prevention on every shell path
Patching shells out to `winget` / `brew` with a package identifier. Every identifier passes a strict allowlist before it reaches a process:

```rust
// src-tauri/src/lib.rs
fn validate_package_id(id: &str) -> Result<(), String> {
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.'|'-'|'_'|'+')) { … }
    let forbidden = ["..","//","\\","/","\n","\r","\t",";","&&","||","|","`","$",
                     "(",")","{","}","<",">","\"","'","~","@","!"];
    …
}
```

This runs before **both** the normal and the elevated code paths, and a unit test asserts that *every entry in the built-in package map* passes it — so a bad table entry can never become an injection vector. `--disable-interactivity` is set on all winget calls to prevent UAC prompt injection, and captured stdout is capped at 4 KB.

### 2. No secrets in the client
The AI explanation feature needs an Anthropic API key. Shipping one in a desktop binary means shipping it to every user, so the key never enters the app. Requests go through a Cloudflare Worker that enforces:

- origin allowlist (`tauri://` only in production — dev origins are gated behind an env flag)
- app-token auth with a **constant-time** comparison
- per-IP rate limiting (KV-backed)
- request validation: model pinning, token caps, message caps, no `system`/`tools`/`stream` overrides
- prompt-injection pattern filtering, server-side system prompt injection
- response scrubbing

A build without `VITE_APP_TOKEN` **disables AI** rather than falling back to a placeholder token that is public in this repo.

### 3. Privilege model, handled honestly
Updating a per-user app (Chrome) needs no elevation; updating a per-machine app (7-Zip, Notepad++) does. The app runs unelevated, detects when an update was blocked by permissions, and surfaces a **"Retry as admin"** action instead of reporting a misleading "no update found."

- **Windows:** relaunches winget through `Start-Process -Verb RunAs` — one expected UAC prompt, with a declined prompt (exit 1223) reported clearly.
- **macOS:** opens Terminal running the `brew` command so the user can authenticate, because Homebrew must never run as root.

### 4. Calibrated confidence — the false-positive problem
A naive NVD keyword search reports a fully-patched Chrome as vulnerable to CVEs from 2009. Two filters fix this:

- **Version matching** parses each CVE's CPE ranges (`versionStartIncluding` / `versionEndExcluding`, plus pinned versions) and drops CVEs whose ranges provably exclude the installed version.
- **Product matching** restricts a CVE's CPE entries to those that actually identify the scanned app, so an Adobe CVE that merely name-drops "Chrome" in its description doesn't surface under Chrome. Matching is on whole tokens, so `git` never matches `gitlab`.

Crucially, when NVD provides no version data the CVE is **not** cleared — it's kept and labelled `VER?`. The tool says "I don't know" rather than guessing in either direction.

### 5. Failing loudly instead of silently
Two places where the tool could have quietly lied to the user:

- **NVD rate limiting.** NVD throttles unauthenticated callers to ~5 requests / 30s. A throttled lookup returns no CVEs — which renders identically to "this app is safe." Scans are now paced and cached (12 h), retry with backoff on 429/403, and a still-throttled lookup is reported as an **error with no result stored**, because a missing scan is honest and a stored empty one is a false "SAFE."
- **The KEV outage state.** If CISA's catalog can't be loaded, the UI shows an amber **"KEV unavailable"** rather than a green "KEV 0."

---

## Case study: a false negative hiding behind a green badge

The bug I'm most glad I found.

**Symptom.** During a debug pass, the KEV ("actively exploited") count always read `0`, and no app was ever flagged as under active attack. Nothing errored. The dashboard showed a reassuring green badge.

**Diagnosis.** The catalog was being fetched from the webview:

```js
await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
```

`cisa.gov` serves that feed **without an `Access-Control-Allow-Origin` header**:

```console
$ curl -sI -H "Origin: https://tauri.localhost" https://www.cisa.gov/.../known_exploited_vulnerabilities.json | grep -i access-control
$                                    # ← nothing. NVD, by contrast, returns: access-control-allow-origin: *
```

A Tauri webview is a browser context, so it enforces CORS exactly like Chrome does. The request was blocked, the `catch` returned an empty set, and every app silently compared clean against an empty catalog. **I had initially dismissed these as a local-dev artifact — they were reproducing in the packaged app too.**

**Impact.** A false negative in the highest-severity signal the product has, presented to the user as an all-clear.

**Fix.** Two changes, because the architectural fix alone wasn't enough:
1. Move the fetch into Rust (`fetch_kev_catalog`), where `reqwest` is not subject to CORS. Cached to disk for 12 h; serves a stale catalog on failure rather than an empty one.
2. Change the failure mode. `fetchKEV()` now returns `{ set, ok }` and the UI renders **"KEV unavailable"** when `ok` is false.

**Takeaway.** The bug wasn't the CORS blocking — it was the `catch` that turned an infrastructure failure into a security assurance. Every `catch` in a security tool should be asked: *does this failure mode lie to the user?*

---

## Privacy

The app claimed "All data local · No telemetry" while loading webfonts from Google on every launch — sending the user's IP to a third party on startup. Fonts are now self-hosted (64 KB bundled), so the claim is true and the UI works offline. Verified: zero `googleapis`/`gstatic` references in the built output.

Runtime network calls are limited to NVD, CISA, and the AI proxy (only when the user explicitly requests an explanation).

The webview runs under a locked-down CSP — `object-src 'none'`, `base-uri 'self'`, `form-action 'none'`, `frame-ancestors 'none'`, no font/script CDNs — with dev-only origins isolated in a separate `devCsp`.

---

## Testing

```bash
npm test                                            # 26 frontend tests (Vitest)
cargo test --manifest-path src-tauri/Cargo.toml     # 16 Rust tests
```

Rust tests cover the input validators and the package-ID map. Frontend tests cover the CVE matching logic — deliberately organised by failure direction, since the two failure modes have very different costs:

- **false positives** — patched app still reported vulnerable, wrong product matched, `git` vs `gitlab`
- **false negatives** — in-range CVE missed, nested CPE nodes skipped, a CVE cleared because NVD omitted version data

The suite is mutation-tested: inverting the exclusive-bound comparison, switching product matching from whole-token to substring, and clearing unbounded CVEs each cause failures (2, 1, and 2 tests respectively).

---

## Architecture

```
src/
  App.jsx                  UI, scan orchestration, tabs
  lib/cveMatch.js          version + CPE product matching   ← unit-tested in isolation
  lib/cveMatch.test.js
  components/              Onboarding, Settings, History, Help (Glossary + Stay Safe), Logo, Icons
src-tauri/src/lib.rs       Rust commands: inventory, patching, KEV fetch, storage, tray, notifications
patchguard-proxy/          Cloudflare Worker AI proxy
```

**Inventory:** Windows registry (3 hive paths), macOS `/Applications` + Homebrew, Linux dpkg.
**Matching:** installed display names are fuzzy-matched to winget package IDs and CPE products via curated token maps (~55 apps), with Python's version-pinned IDs handled specially.

---

## User-facing security education

Patching can't stop social engineering, so the app ships a **Stay Safe** guide covering the attacks that actually reach consumers: the "paste this command into PowerShell" trick (ClickFix), tech-support scams pushing remote-access tools, fake optimizers and antivirus, and gift-card/crypto payment demands. It's carefully worded — AnyDesk and TeamViewer are legitimate software; the red flag is *being told to install one by someone who contacted you first*.

A **Glossary** explains every term the app uses (CVE, CVSS, KEV, NVD, UAC, "needs admin") in plain English, with inline ⓘ tooltips at each term's first appearance.

---

## Running it

```bash
npm install
npm run tauri dev      # requires Rust 1.77+ and Node 20+
npm run tauri build    # produces .exe / .dmg
```

Copy `.env.example` to `.env.local` for the AI proxy config. An optional free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (Settings → Scan Speed) speeds scanning ~8×.

---

## Known limitations

Being explicit about what isn't done:

- **Background scanning is UI-bound.** The Rust scheduler fires an event, but CVE lookups live in the frontend, so scheduled scans only run while the window is open.
- **Coverage is limited to the curated maps** (~55 apps). Unmapped apps scan but can't be auto-patched, and there's no vendor-page fallback yet.
- **Email digest and launch-at-login** are settings toggles with no backend behind them.
- **The auto-updater is not wired** — no updater config or signing key yet.
- **Scope is third-party apps only** — not the OS itself, Microsoft Store apps, or browser extensions.

## License

MIT — see [LICENSE](LICENSE).
