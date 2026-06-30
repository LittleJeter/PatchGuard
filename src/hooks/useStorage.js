// src/hooks/useStorage.js — Tauri invoke wrappers with localStorage fallback

const invoke = window.__TAURI__?.core?.invoke
  || window.__TAURI__?.tauri?.invoke
  || (async (cmd, args) => {
    if (cmd === "load_scan_results")  { try { return JSON.parse(localStorage.getItem("pg_last_scan") || "null"); } catch { return null; } }
    if (cmd === "load_scan_history")  { try { return JSON.parse(localStorage.getItem("pg_history")   || "[]");   } catch { return []; }  }
    if (cmd === "save_scan_results")  { try { localStorage.setItem("pg_last_scan", JSON.stringify(args.data)); const h=JSON.parse(localStorage.getItem("pg_history")||"[]"); h.unshift(args.data); h.length>30&&(h.length=30); localStorage.setItem("pg_history",JSON.stringify(h)); } catch {} return null; }
    if (cmd === "load_settings")      { try { return JSON.parse(localStorage.getItem("pg_settings")  || "null"); } catch { return null; } }
    if (cmd === "save_settings")      { try { localStorage.setItem("pg_settings", JSON.stringify(args.settings)); } catch {} return null; }
    if (cmd === "clear_all_data")     { localStorage.removeItem("pg_last_scan"); localStorage.removeItem("pg_history"); return null; }
    if (cmd === "check_for_updates")  { return { available: false, current_version: "1.0.0" }; }
    if (cmd === "start_scheduler")    { return null; }
    return null;
  });

export const defaultSettings = () => ({
  scan_interval_hours: 24, auto_patch: false,
  notify_on_critical: true, notify_on_kev: true,
  email_digest: false, email_address: null,
  launch_at_login: false, onboarding_complete: false,
});

export const loadSettings    = async ()  => { try { return await invoke("load_settings") || defaultSettings(); } catch { return defaultSettings(); } };
export const saveSettings    = async s   => { try { await invoke("save_settings", { settings: s }); } catch {} };
export const loadLastScan    = async ()  => { try { return await invoke("load_scan_results"); } catch { return null; } };
export const loadScanHistory = async ()  => { try { return await invoke("load_scan_history") || []; } catch { return []; } };
export const saveScanResults = async d   => { try { await invoke("save_scan_results", { data: d }); } catch {} };
export const clearAllData    = async ()  => { try { await invoke("clear_all_data"); } catch {} };
export const checkForUpdates = async ()  => { try { return await invoke("check_for_updates"); } catch { return { available: false, current_version: "1.0.0" }; } };
export const startScheduler  = async h   => { try { await invoke("start_scheduler", { intervalHours: h }); } catch {} };

export function generateScanId() { return `scan_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`; }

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
      })),
      scanned_at: r.scannedAt || new Date().toISOString(),
      patched: r.patched || false,
      patch_applied_at: r.patchAppliedAt || null,
    })),
    risk_score: riskScore,
    kev_exposed: Object.values(cveResults).reduce((n, r) => n + r.cves.filter(c => kevSet.has(c.id)).length, 0),
  };
}
