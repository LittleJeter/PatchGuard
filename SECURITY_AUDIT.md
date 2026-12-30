# Auditing My Own Vibe-Coded App: Security Holes Found & How We Fixed Them (`PatchGuard Pro`)

> *"You can build an app in one weekend with AI. Someone can break it in 5 minutes, just by changing a number in the URL."*

## The 30-Second Plain-English Summary

1. **What was wrong across the initial prototype & follow-up audit passes:**
   - **OS shell re-parsing on Windows (`open_url`)**: Passing NVD-sourced URLs to `cmd /C start "" <url>` allowed `&` in legal query strings (`https://example.com/a?x=1&calc`) and `%VAR%` to execute second commands because `cmd.exe` re-parses arguments that lack whitespace.
   - **CORS-silenced CISA KEV outage + degraded risk-dial inversion**: Fetching CISA KEV in the browser webview failed silently due to missing `Access-Control-Allow-Origin` on `cisa.gov` (`catch` returned an empty set → green `KEV 0`). Even after moving KEV fetch to Rust `reqwest`, when CISA KEV was unreachable (`kevOk === false`), the Dashboard risk dial dropped numerically (`41 → 37`), making a lost threat feed look like a security *improvement*.
   - **Cross-product CPE false positives (`Zoom` matching `Zoom Player` & `Zoom X3 ADSL modem`)**: Single-token CPE containment matched any vendor/product containing `zoom`, mis-attributing unrelated hardware/media-player CVEs as `AFFECTED`.
   - **Unbounded CISA KEV deserialization & lost version verdicts on restart**: `fetch_kev_catalog` called `resp.json()` without a byte cap or `CVE-YYYY-NNNN+` validation, and `StoredCVE` omitted `version_match`, causing reloaded scans to lose `affected` verdicts (`VER?`).
   - **Broken AI Worker model pin (`claude-sonnet-5`) & single-vendor lock-in**: `patchguard-proxy/src/worker.js` pinned an invalid upstream model ID (`claude-sonnet-5`) without body-byte limits or multi-provider fallback.
2. **What we changed:**
   - Replaced `cmd /C start` with shell-free `rundll32 url.dll,FileProtocolHandler` + strict RFC 3986 / no-userinfo `validate_url()` and leading-dash-blocking `validate_package_id()`.
   - Enforced a `10 MB` streaming byte cap + strict `^CVE-\d{4}-\d{4,7}$` entry validation in Rust `fetch_kev_catalog`, persisted `#[serde(default)] version_match` in `StoredCVE`, and updated `deriveRiskDial()` so a degraded KEV feed renders `–` (`KEV DEGRADED`) instead of a lower numeric score (`37`), alongside `–` on unscanned first-run severity tiles.
   - Disambiguated single-token CPE product matching (`CPE_PRODUCT_ALLOWLIST` in `src/lib/cveMatch.js`) so `Zoom` only matches official Zoom client CPE products, eliminating `inmatrix:zoom_player` and `zoom_x3_adsl_modem` false positives.
   - Upgraded `patchguard-proxy/src/worker.js` with a `32 KB` payload ceiling (`413`), dotfile/traversal `404` blocking, `Content-Security-Policy: default-src 'none'`, valid model allowlisting (`gemini-2.5-flash` primary + `claude-sonnet-4-5` fallback), constant-time `X-App-Token`, KV fail-closed rate limiting (`503` if unconfigured in production), and a clearly badged deterministic local rule fallback when no proxy is configured.
3. **How we proved it works:** **`65` automated tests passing** (`38` Vitest frontend/Worker tests + `27` Rust `cargo test` unit tests), clean production Vite bundle (`0` third-party font/telemetry requests), and **`0` AppSec smells** from `scan_appsec_smells.py`.

---

## Executive Audit Scorecard

| Attack Vector / Honesty Failure Tested | Prototype Status | Where It Showed Up | Hardened Remediation |
|---|---|---|---|
| **1. Shell / argument injection via package ID or NVD URL** | **VULNERABLE (Fixed)** | `src-tauri/src/lib.rs` (`open_url`, `patch_app`) | Removed `cmd.exe`; `rundll32` / `open --` / `xdg-open` direct argv; `validate_package_id()` blocks metacharacters, `..`, and leading `-` flags; `validate_url()` rejects non-RFC3986 chars & userinfo (`@`). |
| **2. Forged origin, missing token, or unmetered Worker abuse** | **HARDENED** | `patchguard-proxy/src/worker.js` | `tauri://` origin allowlist in prod (`403`), constant-time `timingSafeEqual` `X-App-Token` (`401`), fail-closed `RATE_LIMIT_KV` (`503` if missing in prod, `429` over `20/hr`), `32 KB` body cap (`413`). |
| **3. Oversized or poisoned upstream CISA KEV JSON** | **VULNERABLE (Fixed)** | `src-tauri/src/lib.rs` (`fetch_kev_catalog`) | Streamed chunk accumulator aborts at `10 MB` (`MAX_KEV_FEED_BYTES`) before `serde_json::from_slice`; filters `cveID` through `is_valid_cve_id()`. |
| **4. Degraded feed rendered as lower risk (`41 → 37`)** | **BUG (Fixed)** | `src/App.jsx`, `src/hooks/useStorage.js` | `deriveRiskDial()` returns `state: "degraded"`, `displayValue: "–"`, `label: "KEV DEGRADED"` whenever `!kevLoading && !kevOk`; first-run unscanned severity tiles also render `–`. |
| **5. Cross-product CPE false positives (`Zoom` vs `Zoom Player`)** | **BUG (Fixed)** | `src/lib/cveMatch.js` | Added `CPE_PRODUCT_ALLOWLIST` for ambiguous single-token identifiers (`zoom`, `python`, `winrar`, `git`) so product field must match the actual application rather than substring/token containment. |
| **6. Prompt injection & client `system` / `tools` override** | **HARDENED** | `patchguard-proxy/src/worker.js` | Rejects `system`, `tools`, `stream`, invalid models (`claude-sonnet-5`), and override phrases (`400`); injects `SYSTEM_PROMPT` server-side on Gemini `2.5 Flash` & Anthropic requests. LLMs never touch CVE scoring or patching. |
| **7. Third-party startup IP leak & PII in title bar** | **VULNERABLE (Fixed)** | `index.html`, `src-tauri/src/lib.rs`, `tauri.conf.json` | Self-hosted `NunitoSans` and `JetBrainsMono` `.woff2` fonts; removed OS hostname/username collection; strict webview CSP without `'unsafe-inline'` in `script-src`. |

---

## Before & After Code Fixes

### 1. Eliminating `cmd.exe` Re-Parsing in `open_url` (`src-tauri/src/lib.rs`)

**Before (Vulnerable):**
```rust
// '&' in a legal query string was split by cmd.exe into a second command:
std::process::Command::new("cmd")
    .args(["/C", "start", "", &url])
    .spawn()?;
```

**After (Hardened):**
```rust
validate_url(&url)?; // http/https only, RFC 3986 charset, no user@host spoofing
#[cfg(target_os = "windows")]
std::process::Command::new("rundll32")
    .arg("url.dll,FileProtocolHandler")
    .arg(&url)
    .spawn()
    .map_err(|e| format!("Failed to open URL: {}", e))?;
```

### 2. Bounded `10 MB` KEV Stream & Strict CVE ID Validation (`src-tauri/src/lib.rs`)

**Before (Unbounded):**
```rust
let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
let cve_ids: Vec<String> = json["vulnerabilities"].as_array()
    .map(|v| v.iter().filter_map(|x| x["cveID"].as_str().map(String::from)).collect())
    .unwrap_or_default();
```

**After (Hardened):**
```rust
let mut buf = Vec::new();
while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
    if buf.len().saturating_add(chunk.len()) > MAX_KEV_FEED_BYTES {
        return Err("CISA feed exceeded 10 MB safety limit".into());
    }
    buf.extend_from_slice(&chunk);
}
let cve_ids = parse_kev_feed_bytes(&buf)?; // filters through is_valid_cve_id (^CVE-\d{4}-\d{4,7}$)
```

### 3. Honest Degraded KEV Risk Dial (`src/hooks/useStorage.js`)

**Before (Misleading numeric drop `41 → 37` when KEV failed):**
```javascript
const unscored = scanned === 0;
// When kevOk === false, riskScore lost its +16*kevN term and rendered 37 ("FAIR")
<text>{unscored ? "–" : riskScore}</text>
```

**After (Fails loudly to `–` / `KEV DEGRADED`):**
```javascript
if (!kevLoading && !kevOk) {
  return {
    state: "degraded",
    displayValue: "–",
    progressValue: null,
    ringRatio: 0,
    label: "KEV DEGRADED",
    color: "#CA8A04",
    ariaLabel: "Risk score unavailable — CISA KEV catalog could not be loaded",
  };
}
```

### 4. Multi-Provider Gemini / Anthropic Worker with Valid Model Allowlist (`patchguard-proxy/src/worker.js`)

**Before (Broken `claude-sonnet-5` pin, no byte cap, single vendor):**
```javascript
const ALLOWED_MODEL = "claude-sonnet-5"; // invalid upstream model ID
```

**After (Allowlisted `gemini-2.5-flash` primary + `claude-sonnet-4-5` fallback + `32 KB` `413` cap):**
```javascript
export const ALLOWED_MODELS = new Set([
  "auto",
  "gemini-2.5-flash",
  "claude-sonnet-4-5",
  "claude-sonnet-4-20250514",
]);
if (new TextEncoder().encode(rawText).length > MAX_BODY_BYTES) {
  return err("Payload too large", 413, c);
}
```

---

## Automated Security Regression Checklist (`cargo test` + `vitest`)

- [x] Shell metacharacters, `..` traversal, and leading-dash flags (`--uninstall`) rejected by `validate_package_id`
- [x] `javascript:`, `file:`, CRLF header injection, spaces/pipes/quotes, and `user@evil.example` userinfo rejected by `validate_url`
- [x] KEV parser rejects `> 10 MB` payloads and non-CVE strings (`javascript:alert(1)`)
- [x] `StoredCVE` persists `version_match` (`affected` vs `unknown`) and loads legacy JSON safely via `#[serde(default)]`
- [x] Worker rejects non-Tauri origins in production (`403`), wrong `X-App-Token` in constant time (`401`), missing `RATE_LIMIT_KV` (`503`), `> 32 KB` bodies (`413`), dotfile probes (`404`), and `system`/`tools`/prompt-injection payloads (`400`)
- [x] Worker routes `gemini-2.5-flash` to Google Gemini API with server-pinned `SYSTEM_PROMPT` and normalizes response JSON
- [x] Degraded KEV state renders `–` (`KEV DEGRADED`) rather than a lower numeric risk score
- [x] `Zoom` CPE matching rejects `inmatrix:zoom_player`, `zoom:zoom_x3_adsl_modem`, and `zoom_media_gallery`

---

## What Has Not Been Exercised (Honest Production Boundaries)

- **No end-to-end packaged desktop execution:** The Rust backend compiles, links, and passes all `27` unit tests, and the React UI + Worker pass all `38` Vitest tests, **but** the assembled `.dmg` / `.msi` Tauri desktop app has not been run end-to-end against a real machine's Windows Registry, real `winget` / Homebrew updates, UAC / Terminal elevation prompts, system tray, or OS notifications.
- **Host-only local compilation:** `cfg(windows)` and `cfg(linux)` Rust branches are verified statically / in CI rather than executed on physical Windows or Linux hosts.
- **Curated CPE & package maps (~55 consumer apps):** Unmapped applications fall back to un-scoped CPE version matching and manual update instructions; broader CPE vendor+product resolution beyond the curated allowlist remains future work.
- **Eventual-consistency KV rate limit:** Cloudflare Workers KV read-modify-write is a cost-control guardrail (`20 req/hr/IP`), not an atomic Durable Object quota.
