# PatchGuard Pro

[![CI](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/PatchGuard/actions/workflows/ci.yml)

**A desktop vulnerability scanner for non-technical users.** It inventories the software installed on your machine, checks each app against the NIST NVD and CISA's Known Exploited Vulnerabilities catalog, explains the risk in plain English, and patches it with one click.

Built with Tauri 2 (Rust backend) + React 19. Windows and macOS.

![PatchGuard Pro dashboard: system risk 41, 17 CVEs across 10 apps, 1 on CISA's actively-exploited list](docs/screenshots/dashboard.png)

<sub>**About these screenshots.** They are captures of the running app, not
mockups. Every CVE, CVSS score, description and version verdict comes from a
live NIST NVD query, and the KEV column is matched against the real CISA
catalog for the date shown (1,685 entries). The installed-app inventory is the
built-in demo set rather than a real machine, and the AI write-up is a
representative response in the schema the app requests — everything else is the
product doing its actual job.</sub>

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
    // The character allowlist is what does the work: every shell metacharacter,
    // quote, space and path separator is outside it.
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.'|'-'|'_'|'+')) { … }
    // An ID starting with '-' would be read by winget/brew as a *flag* rather
    // than a package — the argument-level equivalent of shell injection.
    if id.starts_with('-') { … }
    if id.contains("..")   { … }
    Ok(())
}
```

This runs before **both** the normal and the elevated code paths, and a unit test asserts that *every entry in the built-in package map* passes it — so a bad table entry can never become an injection vector. `--disable-interactivity` is set on all winget calls to prevent UAC prompt injection, and captured stdout is capped at 4 KB.

### 1b. The shell that wasn't there: `cmd /C start`

`open_url` opened a CVE's reference page in the user's browser. On Windows it did this:

```rust
Command::new("cmd").args(["/C", "start", "", &url])   // ← the bug
```

Rust passes arguments to `CreateProcess` as data, which is safe — but `cmd.exe` then **re-parses its own command line**, and Rust only quotes an argument that contains whitespace. `&` doesn't trigger quoting, and `&` is both perfectly legal in a URL query string *and* a command separator to cmd:

```
https://example.com/a?x=1&calc     →  cmd runs:  start "" https://example.com/a?x=1
                                                  calc
```

The URLs in question come from NVD reference data — untrusted external input. `%VAR%` expansion was available on the same path.

The fix removes the shell rather than trying to escape for it. `rundll32 url.dll,FileProtocolHandler <url>` receives the URL as a single `CreateProcess` argument with no command interpreter anywhere in the chain, so `&` is inert. `validate_url()` was tightened alongside it to the RFC 3986 character set (rejecting whitespace, quotes, backslash, `< > | ^` and backtick) and to reject userinfo, since `https://www.microsoft.com@evil.example/` shows one host and opens another.

**Takeaway.** "The arguments are passed safely" is a claim about one layer. It stops being true the moment a second parser — cmd.exe, a shell, `sh -c` — gets to read the same string again.

The `NVD ↗` control on every finding is what made this reachable: it hands an NVD-supplied URL to the OS opener.

![Applications tab: expanded findings for Zoom and Notepad++ with per-CVE NVD links, KEV badges and version verdicts](docs/screenshots/applications.png)

### 2. No secrets in the client (Gemini + Claude Worker proxy & offline fallback)
The optional AI explanation feature routes through a Cloudflare Worker (`patchguard-proxy/src/worker.js`) supporting **Google Gemini (`gemini-2.5-flash`, primary)** and **Anthropic Claude (`claude-sonnet-4-5`, fallback)** — so provider API keys never enter the desktop binary. The Worker enforces:

- origin allowlist (`tauri://` only in production — dev origins are gated behind `ALLOW_DEV_ORIGINS`)
- app-token auth (`X-App-Token`) with a **constant-time** comparison (`401`)
- per-IP rate limiting (KV-backed, **failing closed with `503`** if `RATE_LIMIT_KV` is unconfigured in production)
- `32 KB` payload ceiling (`413`), dotfile `404` guard, and `default-src 'none'` CSP headers
- request validation: strict model allowlist, token/message caps, no `system`/`tools`/`stream` overrides (`400`)
- prompt-injection pattern filtering and server-pinned `SYSTEM_PROMPT`

A build without `VITE_APP_TOKEN` **disables live AI calls** rather than falling back to a public token, and synthesizes a clearly badged **deterministic local rule summary** from CVSS and CISA KEV metadata so offline users still get plain-English guidance. See [SECURITY_AUDIT.md](./SECURITY_AUDIT.md) for the full post-build AppSec audit and `Before`/`After` diffs.

The output is written for someone who does not know what a CPE range is:

![AI remediation modal for Notepad++: plain-English risk summary, CISA KEV callout, and a three-step fix](docs/screenshots/ai-analysis.png)

### 3. Privilege model, handled honestly
Updating a per-user app (Chrome) needs no elevation; updating a per-machine app (7-Zip, Notepad++) does. The app runs unelevated, detects when an update was blocked by permissions, and surfaces a **"Retry as admin"** action instead of reporting a misleading "no update found."

- **Windows:** relaunches winget through `Start-Process -Verb RunAs` — one expected UAC prompt, with a declined prompt (exit 1223) reported clearly.
- **macOS:** opens Terminal running the `brew` command so the user can authenticate, because Homebrew must never run as root.

![Patch All modal: three apps updated, two reporting "Needs admin", with a "Retry 2 as admin" action](docs/screenshots/patch-all.png)

Per-machine installers surface as **Needs admin** rather than as failures, and the retry pass re-runs only those two.

### 4. Calibrated confidence — the false-positive problem
A naive NVD keyword search reports a fully-patched Chrome as vulnerable to CVEs from 2009. Two filters fix this:

- **Version matching** parses each CVE's CPE ranges (`versionStartIncluding` / `versionEndExcluding`, plus pinned versions) and drops CVEs whose ranges provably exclude the installed version.
- **Product matching** restricts a CVE's CPE entries to those that actually identify the scanned app, so an Adobe CVE that merely name-drops "Chrome" in its description doesn't surface under Chrome. Matching is on whole tokens, so `git` never matches `gitlab`.

Crucially, when NVD provides no version data the CVE is **not** cleared — it's kept and labelled `VER?`. The tool says "I don't know" rather than guessing in either direction.

In the Applications capture above, Notepad++ 8.5.4 shows five findings tagged `v8.5.4 AFFECTED`, two tagged `VER?`, and a footer reading *"12 more CVEs hidden — fixed in your version or a different product."* Those three states are the whole design: confirmed, unknown, and provably excluded — never silently dropped.

![CVE Explorer: 17 findings filterable by severity, with the CISA KEV band pinned above the table](docs/screenshots/cve-explorer.png)

### 5. Failing loudly instead of silently
Two places where the tool could have quietly lied to the user:

- **NVD rate limiting.** NVD throttles unauthenticated callers to ~5 requests / 30s. A throttled lookup returns no CVEs — which renders identically to "this app is safe." Scans are now paced and cached (12 h), retry with backoff on 429/403, and a still-throttled lookup is reported as an **error with no result stored**, because a missing scan is honest and a stored empty one is a false "SAFE."
- **The KEV outage state.** If CISA's catalog can't be loaded, the UI shows an amber **"KEV unavailable"** rather than a green "KEV 0."

### 6. The dashboard is not allowed to reassure without evidence

The KEV bug below turned out to be one instance of a general pattern, so it became a rule the whole UI is now held to: **an absence of data is never rendered as an assurance.**

Applying it found three more of the same bug:

| Where | Said | Actually meant |
|---|---|---|
| Risk dial, first run | green **SECURE · 0** | nothing had been scanned at all |
| Protection Status | **AI remediation · Secure proxy** | this build has no proxy configured |
| Settings → Check Now | **"You're on the latest version"** | the update URL was a `YOUR_ORG` placeholder that 404s |
| AI analysis header | a green **SAFE** chip | the badge was hardcoded to `level="NONE"`, so it read SAFE on every app — including one rated CRITICAL by the same header row |
| Dashboard KEV counter, catalog unreachable | a green **0** | nothing was checked, so zero is not a finding. It now reads `–`, matching what the Threat Intel card already said. Found by screenshotting the degraded state rather than the healthy one. |

All three now report what they actually know: `NOT SCANNED`, `Not configured`, and `no release channel in this build`. The update check carries an explicit `configured` flag rather than letting a failed request look like a negative result, and the settings screen no longer offers an email-digest or launch-at-login toggle, because neither had any implementation behind it.

![First-run dashboard: the risk dial reads NOT SCANNED with em-dashes instead of a green zero](docs/screenshots/dashboard-first-run.png)

The first-run dial. Before, this said **SECURE · 0** in green.

---

## Case study: the build that never built

Worth recording next to the CORS bug below, because it has the same shape.

The Tauri backend did not compile. Three defects sat in `main`:

- `tauri.conf.json` carried a `"_comment"` key inside `app.security`, and `installMode: "perUser"`
  where the schema expects `currentUser`. Tauri's config schema is strict; both fail the build
  script before a single line of Rust is compiled.
- `.emit()` was called in four places with no `use tauri::Emitter` import. Tauri 2 moved `emit`
  off `Manager`, so this is three `E0599`s.

None of this is subtle — a single `cargo test` surfaces all of it in seconds. It survived because
the frontend ran fine in a browser (the Tauri bridge falls back to mocks), the tests that were run
were the frontend ones, and the Rust was reviewed by reading rather than by compiling. The visible
half of the app worked, so the invisible half was assumed to.

**Takeaway.** Reading code is not running it, and a review that never invokes the compiler is a
review of what the code appears to say. The same instinct that makes this tool refuse to report an
unchecked machine as secure applies to its own test claims.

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

The app also stopped collecting the machine's hostname and username. Neither was used for anything, and the hostname was rendered in the title bar — where "Alex-MacBook-Pro" identifies the owner in every screenshot and support ticket. The title bar shows the OS and architecture instead.

Runtime network calls are limited to NVD, CISA, and the AI proxy (only when the user explicitly requests an explanation).

The webview runs under a locked-down CSP — `object-src 'none'`, `base-uri 'self'`, `form-action 'none'`, `frame-ancestors 'none'`, no font/script CDNs — with dev-only origins isolated in a separate `devCsp`. `script-src` carries no `'unsafe-inline'`: the Vite build emits zero inline scripts and Tauri injects its IPC bootstrap through the webview's init-script hook rather than the document, so dropping it costs nothing and removes the main XSS primitive from a UI that renders NVD-supplied CVE text.

---

## Testing & AppSec Audit

See [SECURITY_AUDIT.md](./SECURITY_AUDIT.md) for the full post-build Application Security & honesty audit (`Before`/`After` code fixes and abuse-case matrix).

```bash
npm test                                            # 38 frontend & Worker tests (Vitest)
cargo test --manifest-path src-tauri/Cargo.toml     # 27 Rust tests
```

Rust tests (`27`) cover the input validators, the package-ID map, the update-channel
slug, bounded `10 MB` CISA KEV parsing + `CVE-YYYY-NNNN+` validation, `StoredCVE` version-verdict persistence, and settings backward-compatibility (an older `settings.json` or `last_scan.json`
missing newer keys must still load). Frontend & Worker tests (`38`) cover CVE version/product matching (including single-token CPE product disambiguation for `Zoom` vs `Zoom Player` / `Zoom X3 ADSL modem`), degraded KEV risk-dial honesty (`KEV DEGRADED` `–` rather than a lower numeric score), and negative Worker AppSec abuse cases (`401`/`403`/`404`/`413`/`503` + Gemini/Anthropic routing):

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

## More of the interface

<details>
<summary><b>Onboarding, Scan History, Threat Intel, Glossary and Settings</b> — click to expand</summary>

<br>

**Onboarding** — five steps, and the scan starts when the user finishes rather than while they are still reading about it.

![Onboarding step two: Scan, Check, Fix explained in three cards](docs/screenshots/onboarding.png)

**Scan History** — one row per completed scan *run*. Appending on every per-app save meant a 30-app scan wrote 30 rows and rolled the entire 30-entry history off the end in a single pass; `save_scan_results` now takes an `append_history` flag so only a finished run is recorded. The two rows below are a full scan and the automatic re-check that follows patching — risk 46 → 34.

![Scan History: risk-score trend chart with two runs, 46 falling to 34, flagged "Improving"](docs/screenshots/history.png)

**Threat Intel** — where each number comes from, including the ones this build cannot back up.

![Threat Intel: CISA KEV 1,685 entries, NVD live, Claude AI proxy, winget/brew validation](docs/screenshots/threat-intel.png)

**Glossary** — every term the app puts on screen, in plain English.

![Glossary tab explaining CVE, CVSS, KEV, NVD and admin permissions](docs/screenshots/glossary.png)

**Settings** — only switches that are wired to real behaviour.

![Settings: scan frequency, auto-patch, optional NVD API key, notification toggles, updates and data controls](docs/screenshots/settings.png)

</details>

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

- **The packaged desktop app has never been run end to end.** This is the big one. The Rust backend
  compiles, links and passes its unit tests, but the assembled Tauri application has not been
  launched against a real machine — so the registry inventory, real `winget` / Homebrew invocation,
  the UAC and Terminal elevation flows, the tray icon and OS notifications are unexercised at
  runtime. Everything in the screenshots comes from a browser harness where the Tauri bridge is
  mocked; the CVE data flowing through it is live, the patch results are simulated.
- **Only the host target compiles locally.** The `cfg(windows)` and `cfg(linux)` branches are
  checked by CI, not run.
- **Background scanning is UI-bound.** The Rust scheduler fires an event, but CVE lookups live in the frontend, so scheduled scans only run while the window is open.
- **Coverage is limited to the curated maps** (~55 apps). Unmapped apps scan but can't be auto-patched, and there's no vendor-page fallback yet.
- **Update checks are opt-in at build time.** Set `PATCHGUARD_UPDATE_REPO=owner/repo` to enable them; without it the app says so rather than reporting itself current. Binary signing and a real auto-updater are still not wired.
- **Legacy saved scans default unknown version verdicts safely.** Newly saved scans persist per-CVE `version_match` (`affected` vs `unknown`), while older `last_scan.json` snapshots written before `version_match` existed load cleanly as `VER?` (`unknown`).
- **The proxy's rate limit is a guardrail, not a quota.** KV is eventually consistent and the counter's read-modify-write isn't atomic, so a single IP can overshoot 20/hr slightly under concurrency.
- **Scope is third-party apps only** — not the OS itself, Microsoft Store apps, or browser extensions.

## License

MIT — see [LICENSE](LICENSE).
