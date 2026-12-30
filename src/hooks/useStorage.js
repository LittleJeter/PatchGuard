// src/hooks/useStorage.js — Tauri invoke wrappers with localStorage fallback

// Injected by Vite from package.json (see vite.config.js) so the version shown
// in the UI can never drift from the one that was built.
export const APP_VERSION = typeof __APP_VERSION__ === "string" ? __APP_VERSION__ : "0.0.0";

const _win = typeof window !== "undefined" ? window : undefined;
const invoke = _win?.__TAURI__?.core?.invoke
  || _win?.__TAURI__?.tauri?.invoke
  || (async (cmd, args) => {
    if (cmd === "load_scan_results")  { try { return JSON.parse(localStorage.getItem("pg_last_scan") || "null"); } catch { return null; } }
    if (cmd === "load_scan_history")  { try { return JSON.parse(localStorage.getItem("pg_history")   || "[]");   } catch { return []; }  }
    if (cmd === "save_scan_results")  { try { localStorage.setItem("pg_last_scan", JSON.stringify(args.data)); if (args.appendHistory !== false) { const h=JSON.parse(localStorage.getItem("pg_history")||"[]"); h.unshift(args.data); h.length>30&&(h.length=30); localStorage.setItem("pg_history",JSON.stringify(h)); } } catch {} return null; }
    if (cmd === "load_settings")      { try { return JSON.parse(localStorage.getItem("pg_settings")  || "null"); } catch { return null; } }
    if (cmd === "save_settings")      { try { localStorage.setItem("pg_settings", JSON.stringify(args.settings)); } catch {} return null; }
    if (cmd === "clear_all_data")     { localStorage.removeItem("pg_last_scan"); localStorage.removeItem("pg_history"); return null; }
    if (cmd === "check_for_updates")  { return { available: false, configured: false, current_version: APP_VERSION }; }
    if (cmd === "start_scheduler")    { return null; }
    return null;
  });

// Mirrors UserSettings::default() in src-tauri/src/lib.rs. The email-digest and
// launch-at-login keys were removed on both sides — they were switches with no
// implementation behind them.
export const defaultSettings = () => ({
  scan_interval_hours: 24, auto_patch: false,
  notify_on_critical: true, notify_on_kev: true,
  onboarding_complete: false,
});

export const loadSettings    = async ()  => { try { return await invoke("load_settings") || defaultSettings(); } catch { return defaultSettings(); } };
export const saveSettings    = async s   => { try { await invoke("save_settings", { settings: s }); } catch {} };
export const loadLastScan    = async ()  => { try { return await invoke("load_scan_results"); } catch { return null; } };
export const loadScanHistory = async ()  => { try { return await invoke("load_scan_history") || []; } catch { return []; } };
// appendHistory=false updates only the "current scan" snapshot. Pass true once
// a scan run finishes, so History gets one row per run rather than one per app.
export const saveScanResults = async (d, appendHistory = true) => { try { await invoke("save_scan_results", { data: d, appendHistory }); } catch {} };
export const clearAllData    = async ()  => { try { await invoke("clear_all_data"); } catch {} };
export const checkForUpdates = async ()  => { try { return await invoke("check_for_updates"); } catch { return { available: false, configured: false, current_version: APP_VERSION }; } };
export const startScheduler  = async h   => { try { await invoke("start_scheduler", { intervalHours: h }); } catch {} };

export function generateScanId() { return `scan_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`; }

// Inverse of buildScanData: turn a persisted scan back into the { [appName]:
// { cves, filtered, scannedAt } } map App.jsx holds in state. Without this the
// app saved every scan and then showed "0 scanned" on the next launch.
const VALID_VERSION_MATCHES = new Set(["affected", "not-affected", "unknown"]);

export function hydrateScanResults(scan) {
  if (!scan?.results?.length) return { results: {}, kevIds: [] };
  const results = {};
  const kevIds = [];
  for (const r of scan.results) {
    results[r.app_name] = {
      cves: (r.cves || []).map(c => {
        const rawVerdict = c.version_match || c.versionMatch;
        return {
          id: c.id, score: c.score, severity: c.severity,
          description: c.description || "", published: c.published || "",
          // Persisted rows written before version_match existed default to "unknown"
          // ("VER?") rather than inventing an "affected" verdict we never stored.
          versionMatch: VALID_VERSION_MATCHES.has(rawVerdict) ? rawVerdict : "unknown",
        };
      }),
      filtered: 0,
      scannedAt: r.scanned_at || scan.completed_at || scan.started_at,
      restored: true,
    };
    for (const c of r.cves || []) if (c.is_kev) kevIds.push(c.id);
  }
  return { results, kevIds };
}

export function buildScanData({ cveResults, installedApps, kevSet, riskScore }) {
  return {
    scan_id: generateScanId(),
    started_at: new Date().toISOString(),
    completed_at: new Date().toISOString(),
    total_apps: installedApps.length,
    results: Object.entries(cveResults).map(([appName, r]) => ({
      app_name: appName,
      app_version: installedApps.find(a => a.name === appName)?.version || "Unknown",
      cves: r.cves.map(c => ({
        id: c.id, score: c.score, severity: c.severity,
        description: c.description.slice(0, 200),
        published: c.published, is_kev: kevSet.has(c.id),
        version_match: VALID_VERSION_MATCHES.has(c.versionMatch) ? c.versionMatch : "unknown",
      })),
      scanned_at: r.scannedAt || new Date().toISOString(),
      patched: r.patched || false,
      patch_applied_at: r.patchAppliedAt || null,
    })),
    risk_score: riskScore,
    kev_exposed: Object.values(cveResults).reduce((n, r) => n + r.cves.filter(c => kevSet.has(c.id)).length, 0),
  };
}

/**
 * Pure presentation state for the Dashboard risk dial.
 * Enforces the UI honesty invariant: losing the CISA KEV feed must NEVER render
 * a lower numeric risk score (e.g. 41 → 37) that reads like an improvement.
 */
export function deriveRiskDial({ scanned, kevLoading, kevOk, riskScore }) {
  if (scanned === 0) {
    return {
      state: "unscored",
      displayValue: "–",
      progressValue: null,
      ringRatio: 0,
      label: "NOT SCANNED",
      color: "#64748B",
      ariaLabel: "No apps scanned yet — no risk score available",
    };
  }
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
  const color = riskScore >= 70 ? "#DC2626" : riskScore >= 45 ? "#EA580C" : riskScore >= 20 ? "#CA8A04" : "#16A34A";
  const label = riskScore >= 70 ? "AT RISK" : riskScore >= 45 ? "WARNING" : riskScore >= 20 ? "FAIR" : "SECURE";
  return {
    state: "scored",
    displayValue: String(riskScore),
    progressValue: riskScore,
    ringRatio: Math.max(0, Math.min(1, riskScore / 100)),
    label,
    color,
    ariaLabel: `Risk score ${riskScore} out of 100, ${label}`,
  };
}

/**
 * Deterministic offline remediation guidance when no AI proxy is configured or
 * reachable. Always explicitly badged so it is never mistaken for an LLM call.
 */
export function buildOfflineGuidance(appName, version, cves = [], kevIds = []) {
  const sorted = [...cves].sort((a, b) => (b.score || 0) - (a.score || 0));
  const top = sorted[0];
  const hasKev = kevIds.length > 0;
  const maxScore = top?.score || 0;
  const urgency = hasKev || maxScore >= 9 ? "IMMEDIATE" : maxScore >= 7 ? "HIGH" : maxScore >= 4 ? "MEDIUM" : "LOW";
  return {
    source: "deterministic_local",
    urgency,
    isActivelyExploited: hasKev,
    riskSummary: hasKev
      ? `${appName} v${version || "unknown"} matches ${cves.length} NVD finding${cves.length === 1 ? "" : "s"}, including ${kevIds.length} on CISA's Known Exploited Vulnerabilities list.`
      : `${appName} v${version || "unknown"} matches ${cves.length} NVD finding${cves.length === 1 ? "" : "s"} (highest CVSS ${maxScore.toFixed(1)}).`,
    topThreat: top ? `${top.id} (${top.severity}, CVSS ${top.score})` : "No scored CVE details available.",
    immediateAction: `Update ${appName} to the latest publisher release and re-run Scan to confirm the new version clears ${cves.length === 1 ? "this CVE" : "these CVEs"}.`,
    remediationSteps: [
      `Close running ${appName} windows so the installer can replace locked files cleanly.`,
      `Click Patch in PatchGuard (or install the latest release from the vendor's official update menu).`,
      `Re-scan ${appName} to verify the updated version no longer falls inside affected CPE ranges.`,
    ],
    workarounds: "Restrict untrusted files or links opened in this application until the update is installed.",
  };
}
