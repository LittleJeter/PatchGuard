// src/App.jsx — PatchGuard Pro
// AI calls route through Cloudflare Worker proxy (VITE_PROXY_URL). No API key here.

import { useState, useEffect, useCallback, useRef } from "react";
import Onboarding  from "./components/Onboarding.jsx";
import SettingsPanel from "./components/Settings.jsx";
import History     from "./components/History.jsx";
import { LogoMark, LogoWordmark } from "./components/Logo.jsx";
import { Icon, NAV_ICON } from "./components/Icons.jsx";
import Help from "./components/Help.jsx";
import { InfoTip } from "./components/InfoTip.jsx";
import { versionStatus, appCpeGroups } from "./lib/cveMatch.js";
import { loadSettings, saveSettings, saveScanResults, buildScanData, startScheduler, defaultSettings,
         loadLastScan, hydrateScanResults, deriveRiskDial, buildOfflineGuidance, APP_VERSION } from "./hooks/useStorage.js";

// ─── TAURI BRIDGE ────────────────────────────────────────────────────────────
// Browser-only: remember which apps were "patched" so the mock scanner reports a
// bumped version — lets the post-patch re-scan flow be demoed without a real winget.
const _mockPatched = {};
const invoke = window.__TAURI__?.core?.invoke || window.__TAURI__?.tauri?.invoke
  || (async (cmd, args) => {
    if (cmd === "get_system_info")      return { os:"windows", os_version:"Windows 11", arch:"x86_64", winget_available:true, brew_available:false };
    if (cmd === "scan_installed_apps")  { await new Promise(r => setTimeout(r, 600)); return { platform:"windows", total:MOCK_APPS.length, scan_time_ms:284, apps:MOCK_APPS.map(a => _mockPatched[a.name] ? { ...a, version:_mockPatched[a.name] } : a) }; }
    if (cmd === "patch_app")            { const nm=args?.appName||"App"; const perMachine=/7-?zip|notepad|\bgit\b|python|winrar/i.test(nm); if (!args?.elevated && perMachine) return { app_name:nm, success:false, needs_elevation:true, message:"Needs administrator access to update", stdout:"" }; _mockPatched[nm]="9999.0.0"; return { app_name:nm, success:true, needs_elevation:false, message:args?.elevated?"Update applied (administrator, mock)":"Update applied (mock)", stdout:"Successfully installed" }; }
    if (cmd === "get_available_updates") return ["Google.Chrome","Mozilla.Firefox","Zoom.Zoom"];
    if (cmd === "send_notification")    { console.info("[mock notification]", args?.title, "—", args?.body); return null; }
    if (["save_scan_results","save_settings","start_scheduler","clear_all_data"].includes(cmd)) return null;
    if (["load_scan_results","load_settings"].includes(cmd)) return null;
    if (cmd === "load_scan_history")    return [];
    if (cmd === "check_for_updates")    return { available:false, configured:false, current_version:APP_VERSION };
    if (cmd === "open_url")             { window.open(args?.url, "_blank", "noopener,noreferrer"); return null; }
    return null;
  });
const listen = window.__TAURI__?.event?.listen || (() => Promise.resolve(() => {}));

// CVE IDs come from NVD — untrusted external data that we are about to
// interpolate into a URL and hand to the OS. Only a literal CVE-YYYY-NNNN gets
// a link; Rust's validate_url() is the second, authoritative check.
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const nvdUrlFor = id => (CVE_ID_RE.test(id) ? `https://nvd.nist.gov/vuln/detail/${id}` : null);

async function openExternal(url) {
  if (!url) return;
  try { await invoke("open_url", { url }); }
  catch (e) { console.warn("Could not open URL:", e); }
}

// Escape closes a modal. Registered on the window because the dialog itself
// may not hold focus when the pointer opened it.
function useEscapeKey(onClose, active = true) {
  useEffect(() => {
    if (!active) return undefined;
    const onKey = e => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, active]);
}

// ─── MOCK DATA (browser-only fallback) ───────────────────────────────────────
const MOCK_APPS = [
  { name:"Google Chrome",       version:"120.0.6099.109", publisher:"Google LLC",              install_date:"20240101", winget_id:"Google.Chrome"           },
  { name:"Mozilla Firefox",     version:"121.0",          publisher:"Mozilla",                  install_date:"20231215", winget_id:"Mozilla.Firefox"         },
  { name:"Adobe Acrobat Reader",version:"23.006.20320",   publisher:"Adobe Inc.",               install_date:"20231101", winget_id:"Adobe.Acrobat.Reader.64-bit" },
  { name:"Zoom",                version:"5.16.2",         publisher:"Zoom Video Communications",install_date:"20240115", winget_id:"Zoom.Zoom"               },
  { name:"VLC media player",    version:"3.0.18",         publisher:"VideoLAN",                 install_date:"20230601", winget_id:"VideoLAN.VLC"            },
  { name:"WinRAR 6.20",         version:"6.20.0",         publisher:"win.rar GmbH",             install_date:"20221001", winget_id:null                      },
  { name:"7-Zip 22.01",         version:"22.01",          publisher:"Igor Pavlov",              install_date:"20220601", winget_id:"7zip.7zip"               },
  { name:"Notepad++",           version:"8.5.4",          publisher:"Notepad++ Team",           install_date:"20231001", winget_id:"Notepad++.Notepad++"     },
  { name:"Git",                 version:"2.42.0",         publisher:"Git Community",            install_date:"20231101", winget_id:"Git.Git"                 },
  { name:"Python 3.11.0",       version:"3.11.0",         publisher:"Python Software Foundation",install_date:"20221215",winget_id:"Python.Python.3.11"      },
];

// ─── PROXY AI CALL ───────────────────────────────────────────────────────────
// Both values must be supplied at build time. There is deliberately NO fallback
// token: a release built without VITE_APP_TOKEN would otherwise ship a token
// that is public in this repo. Missing config disables AI instead.
const IS_DEV     = !!import.meta.env.DEV;
const PROXY_URL  = import.meta.env.VITE_PROXY_URL || (IS_DEV ? "http://localhost:8787" : "");
const APP_TOKEN  = import.meta.env.VITE_APP_TOKEN || "";
const AI_MODEL   = import.meta.env.VITE_AI_MODEL  || "gemini-2.5-flash";
const AI_ENABLED = !!(PROXY_URL && APP_TOKEN);

async function callAI(messages) {
  if (!AI_ENABLED) throw new Error("AI is not configured in this build (missing proxy URL or app token).");
  // Only ever send the app token to the configured proxy over TLS (localhost in dev).
  if (!/^https:\/\//i.test(PROXY_URL) && !(IS_DEV && /^http:\/\/localhost(:\d+)?$/i.test(PROXY_URL))) {
    throw new Error("Refusing to send credentials to a non-HTTPS proxy URL.");
  }
  const res = await fetch(PROXY_URL, {
    method:"POST", headers:{ "Content-Type":"application/json", "X-App-Token":APP_TOKEN },
    body: JSON.stringify({ model:AI_MODEL, max_tokens:1000, messages }),
  });
  if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(e.error || `Proxy ${res.status}`); }
  return res.json();
}

async function getAIAnalysis(appName, version, cves, kevIds) {
  // Keep '+' and '#': stripping them turned "Notepad++" into "Notepad" and
  // "C++" into "C", so the model was asked about a different piece of software
  // than the one on screen. Neither character is meaningful in a prompt.
  const safeName = String(appName).replace(/[^\w\s.\-()/+#]/g,"").slice(0,80);
  const safeVer  = String(version).replace(/[^\w.\-]/g,"").slice(0,30);
  const top = cves.slice(0,5).map(c => `${c.id} (CVSS ${c.score}, ${c.severity}${kevIds.includes(c.id)?", CISA KEV":""}): ${c.description.slice(0,100)}`).join("\n");
  const content = `App: ${safeName} v${safeVer}\nCVEs: ${cves.length}${kevIds.length?`\nCISA KEV exposed: ${kevIds.length}`:""}\n\n${top||"None found."}\n\nRespond ONLY with JSON (no fences):\n{"riskSummary":"2-sentence plain-English summary for non-technical user","topThreat":"most dangerous threat in 1 sentence","isActivelyExploited":${kevIds.length>0},"immediateAction":"single most important action now","remediationSteps":["step 1","step 2","step 3"],"workarounds":"temp mitigation if update not possible","urgency":"IMMEDIATE|HIGH|MEDIUM|LOW"}`;
  try {
    const data = await callAI([{ role:"user", content }]);
    return JSON.parse((data.content?.[0]?.text||"").replace(/```json|```/g,"").trim());
  } catch(e) { console.warn("AI failed:", e.message); return null; }
}


// ─── CVE + KEV ───────────────────────────────────────────────────────────────
// NVD throttles unauthenticated callers to ~5 requests / 30s (rolling); with a
// free API key it's ~50 / 30s. We (1) cache results per app+version, (2) pace
// requests so we never trip the limit, and (3) back off + retry on 429/403 —
// so a throttled lookup is reported as an error, never a false "SAFE".
const nvdKey = () => import.meta.env.VITE_NVD_API_KEY
  || (typeof localStorage !== "undefined" ? (localStorage.getItem("pg_nvd_key") || "") : "");
const NVD_INTERVAL = () => nvdKey() ? 800 : 6200;  // ms between live NVD requests
const CVE_TTL = 12 * 3600 * 1000;                   // cache freshness: 12 hours
const CVE_CACHE_MAX = 300;

// Serialized pacing gate — cache hits skip it, so repeat scans stay instant.
let _nvdChain = Promise.resolve(), _nvdLast = 0;
function nvdGate() {
  const p = _nvdChain.then(async () => {
    const wait = Math.max(0, _nvdLast + NVD_INTERVAL() - Date.now());
    if (wait) await new Promise(r => setTimeout(r, wait));
    _nvdLast = Date.now();
  });
  _nvdChain = p.catch(() => {});
  return p;
}

const cveCacheKey = (name, version) => `${name}@@${version || ""}`;
function cveCacheGet(name, version) {
  try {
    const c = JSON.parse(localStorage.getItem("pg_cve_cache") || "{}");
    const e = c[cveCacheKey(name, version)];
    if (e && Date.now() - e.at < CVE_TTL) return e;
  } catch {}
  return null;
}
function cveCachePut(name, version, data) {
  try {
    const c = JSON.parse(localStorage.getItem("pg_cve_cache") || "{}");
    c[cveCacheKey(name, version)] = { cves: data.cves, filtered: data.filtered, at: Date.now() };
    const keys = Object.keys(c);
    if (keys.length > CVE_CACHE_MAX) keys.sort((a, b) => c[a].at - c[b].at).slice(0, keys.length - CVE_CACHE_MAX).forEach(k => delete c[k]);
    localStorage.setItem("pg_cve_cache", JSON.stringify(c));
  } catch {}
}

// Returns { cves, filtered, error, cached }. error ∈ null | "rate_limited" | "network" | "http_<code>".
async function fetchCVEs(appName, appVersion) {
  const hit = cveCacheGet(appName, appVersion);
  if (hit) return { cves: hit.cves, filtered: hit.filtered, error: null, cached: true };

  const kw = appName.replace(/\d+\.[\d.]+/, "").replace(/[()]/g, "").trim();
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(kw)}&resultsPerPage=20`;
  const key = nvdKey();
  const opts = key ? { headers: { apiKey: key } } : undefined;
  const groups = appCpeGroups(appName); // app's CPE product, for cross-product filtering

  for (let attempt = 0; attempt < 3; attempt++) {
    await nvdGate();
    let res;
    try { res = await fetch(url, opts); }
    catch { return { cves: [], filtered: 0, error: "network" }; }

    if (res.status === 429 || res.status === 403) {
      const ra = parseInt(res.headers.get("Retry-After") || "", 10);
      if (attempt < 2) { await new Promise(r => setTimeout(r, Number.isFinite(ra) ? ra * 1000 : (attempt + 1) * 8000)); continue; }
      return { cves: [], filtered: 0, error: "rate_limited" };
    }
    if (!res.ok) return { cves: [], filtered: 0, error: `http_${res.status}` };

    let data; try { data = await res.json(); } catch { return { cves: [], filtered: 0, error: "network" }; }
    const all = (data.vulnerabilities || []).map(v => {
      const cve = v.cve, m = cve.metrics?.cvssMetricV31?.[0] || cve.metrics?.cvssMetricV30?.[0] || cve.metrics?.cvssMetricV2?.[0];
      const score = m?.cvssData?.baseScore || 0;
      const severity = score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : score > 0 ? "LOW" : "NONE";
      return { id: cve.id, score, severity, description: cve.descriptions?.find(d => d.lang === "en")?.value || "", published: cve.published?.split("T")[0] || "", versionMatch: versionStatus(appVersion, cve, groups) };
    });
    // Drop CVEs that don't affect this install — version provably fixed, or a different product.
    const cves = all.filter(c => c.versionMatch !== "not-affected");
    const result = { cves, filtered: all.length - cves.length };
    cveCachePut(appName, appVersion, result);
    return { ...result, error: null };
  }
  return { cves: [], filtered: 0, error: "rate_limited" };
}

// Load the CISA KEV catalog. cisa.gov sends no CORS header, so a direct fetch()
// from the webview is blocked — the catalog MUST come from Rust (reqwest), which
// also caches it on disk. The direct fetch is only a browser-dev fallback and is
// expected to fail there. Returns { set, ok } so the UI can say "unavailable"
// rather than silently implying nothing is actively exploited.
async function fetchKEV() {
  try {
    const cat = await invoke("fetch_kev_catalog");
    if (cat?.cve_ids?.length) return { set: new Set(cat.cve_ids), ok: true };
  } catch { /* fall through to the dev-only direct attempt */ }
  try {
    const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    if (res.ok) {
      const data = await res.json();
      const ids = (data.vulnerabilities || []).map(v => v.cveID);
      if (ids.length) return { set: new Set(ids), ok: true };
    }
  } catch {}
  return { set: new Set(), ok: false };
}

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const SEV = {
  CRITICAL:{ color:"#DC2626", bg:"rgba(220,38,38,0.1)", border:"rgba(220,38,38,0.25)", label:"CRITICAL" },
  HIGH:    { color:"#EA580C", bg:"rgba(234,88,12,0.1)", border:"rgba(234,88,12,0.22)", label:"HIGH"     },
  MEDIUM:  { color:"#CA8A04", bg:"rgba(202,138,4,0.12)", border:"rgba(202,138,4,0.22)", label:"MEDIUM"   },
  LOW:     { color:"#0284C7", bg:"rgba(2,132,199,0.1)", border:"rgba(2,132,199,0.22)", label:"LOW"      },
  NONE:    { color:"#16A34A", bg:"rgba(22,163,74,0.12)", border:"rgba(22,163,74,0.24)", label:"SAFE"     },
};
const sevOrd = s => ({ CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, NONE:4 }[s]??5);

// ─── SMALL COMPONENTS ────────────────────────────────────────────────────────
const Badge = ({ level, small }) => {
  const c = SEV[level]||SEV.NONE;
  return <span style={{ background:c.bg, color:c.color, border:`1px solid ${c.border}`, padding:small?"1px 5px":"2px 8px", borderRadius:4, fontSize:small?"9px":"10px", fontWeight:700, fontFamily:"JetBrains Mono,monospace", letterSpacing:"0.4px", lineHeight:1.5 }}>{c.label}</span>;
};

const ScoreBar = ({ score }) => {
  const c = score>=9?SEV.CRITICAL.color:score>=7?SEV.HIGH.color:score>=4?SEV.MEDIUM.color:SEV.LOW.color;
  return <div style={{ display:"flex", alignItems:"center", gap:7 }}><div style={{ flex:1, height:"2px", background:"rgba(15,23,42,0.08)", borderRadius:1, overflow:"hidden" }}><div style={{ width:`${score*10}%`, height:"100%", background:c, borderRadius:1 }}/></div><span style={{ fontFamily:"JetBrains Mono,monospace", fontSize:10, color:c, fontWeight:600, width:24, textAlign:"right" }}>{score.toFixed(1)}</span></div>;
};

// Inventory placeholder. `loadingApps` was tracked in state but never rendered,
// so a cold start showed a blank Applications tab with no explanation.
const SkeletonRows = ({ n = 6 }) => (
  <div aria-hidden="true">
    {Array.from({ length: n }, (_, i) => (
      <div key={i} style={{ background:"rgba(15,23,42,0.025)", border:"1px solid rgba(15,23,42,0.06)", borderRadius:8, marginBottom:5, padding:"10px 14px", display:"flex", alignItems:"center", gap:10, animation:"pg-shimmer 1.4s ease-in-out infinite", animationDelay:`${i*0.09}s` }}>
        <div style={{ width:28, height:28, borderRadius:7, background:"rgba(15,23,42,0.07)", flexShrink:0 }}/>
        <div style={{ flex:1 }}>
          <div style={{ width:`${38 + ((i*13) % 34)}%`, height:9, borderRadius:4, background:"rgba(15,23,42,0.07)" }}/>
          <div style={{ width:"22%", height:7, borderRadius:4, background:"rgba(15,23,42,0.05)", marginTop:6 }}/>
        </div>
        <div style={{ width:54, height:16, borderRadius:4, background:"rgba(15,23,42,0.05)" }}/>
      </div>
    ))}
  </div>
);

const EmptyState = ({ icon = "search", title, body, action, onAction }) => (
  <div style={{ textAlign:"center", padding:"46px 24px", border:"1px dashed rgba(15,23,42,0.12)", borderRadius:12, background:"#FFFFFF" }}>
    <div style={{ width:42, height:42, borderRadius:12, margin:"0 auto 13px", background:"rgba(124,111,247,0.1)", border:"1px solid rgba(124,111,247,0.22)", display:"flex", alignItems:"center", justifyContent:"center", color:"#6D28D9" }}><Icon name={icon} size={20}/></div>
    <div style={{ fontSize:14, fontWeight:600, color:"#0F172A", marginBottom:5 }}>{title}</div>
    <p style={{ fontSize:12.5, color:"#64748B", lineHeight:1.65, maxWidth:400, margin:"0 auto" }}>{body}</p>
    {action && <button type="button" onClick={onAction} style={{ marginTop:15, background:"linear-gradient(135deg,#8b7dff,#6d5ef0)", border:"none", color:"white", boxShadow:"0 4px 14px rgba(109,94,240,0.35)", padding:"8px 18px", borderRadius:7, cursor:"pointer", fontFamily:"inherit", fontWeight:600, fontSize:12 }}>{action}</button>}
  </div>
);

const Dots = () => <span style={{ display:"inline-flex", gap:3, alignItems:"center" }}>{[0,1,2].map(i=><span key={i} style={{ width:3, height:3, borderRadius:"50%", background:"#7c6ff7", display:"inline-block", animation:"pg-pulse 1.1s ease-in-out infinite", animationDelay:`${i*0.18}s` }}/>)}</span>;

// ─── AI MODAL ────────────────────────────────────────────────────────────────
function AIModal({ app, cves, kevSet, onClose }) {
  const [ai, setAi]       = useState(null);
  const [loading, setLoading] = useState(true);
  const kevIds = cves.filter(c=>kevSet.has(c.id)).map(c=>c.id);
  // The header badge used to be hardcoded to level="NONE", so every app —
  // including one rated CRITICAL a few pixels to the right — was labelled
  // "SAFE" in its own risk analysis. Show the app's real worst severity.
  const worstSev = [...cves].sort((a,b)=>sevOrd(a.severity)-sevOrd(b.severity))[0]?.severity || "NONE";

  useEscapeKey(onClose);
  // Runs once per opened modal — the modal is remounted for each app.
  useEffect(() => { getAIAnalysis(app.name, app.version||"", cves, kevIds).then(r => { setAi(r); setLoading(false); }); }, []);

  const fallback = buildOfflineGuidance(app.name, app.version || "", cves, kevIds);
  const shown = ai || fallback;
  const uc = { IMMEDIATE:SEV.CRITICAL.color, HIGH:SEV.HIGH.color, MEDIUM:SEV.MEDIUM.color, LOW:SEV.LOW.color }[shown?.urgency]||"#16A34A";

  return (
    <div style={{ position:"fixed", inset:0, background:"rgba(15,23,42,0.4)", zIndex:300, display:"flex", alignItems:"center", justifyContent:"center", padding:20, backdropFilter:"blur(10px)" }} onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label={`Security analysis for ${app.name}`}
        style={{ background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.2)", borderRadius:13, width:"100%", maxWidth:490, maxHeight:"88vh", overflow:"auto" }} onClick={e=>e.stopPropagation()}>
        <div style={{ padding:"15px 19px", borderBottom:"1px solid rgba(15,23,42,0.1)", display:"flex", justifyContent:"space-between", alignItems:"flex-start" }}>
          <div>
            <div style={{ display:"flex", alignItems:"center", gap:7, marginBottom:4, flexWrap:"wrap" }}>
              <span title={`Highest CVE severity found for ${app.name}`} style={{ display:"inline-flex" }}><Badge level={worstSev} small/></span>
              <span style={{ fontSize:10, fontFamily:"JetBrains Mono,monospace", color:ai?"#6D28D9":"#475569", background:ai?"rgba(124,111,247,0.12)":"rgba(15,23,42,0.06)", border:`1px solid ${ai?"rgba(124,111,247,0.25)":"rgba(15,23,42,0.14)"}`, padding:"2px 8px", borderRadius:4, fontWeight:700 }}>{ai ? "✦ AI ANALYSIS" : "LOCAL RULE SUMMARY"}</span>
              {shown && (() => {
                const uCol = { IMMEDIATE:SEV.CRITICAL, HIGH:SEV.HIGH, MEDIUM:SEV.MEDIUM, LOW:SEV.LOW }[shown.urgency] || SEV.MEDIUM;
                return <span title="How soon this should be dealt with" style={{ background:uCol.bg, color:uCol.color, border:`1px solid ${uCol.border}`, padding:"2px 8px", borderRadius:4, fontSize:9, fontWeight:700, fontFamily:"JetBrains Mono,monospace", letterSpacing:"0.4px", lineHeight:1.5 }}>FIX: {shown.urgency}</span>;
              })()}
            </div>
            <div style={{ fontSize:14, fontWeight:600, color:"#0F172A" }}>{app.name} <span style={{ color:"#64748B", fontWeight:400, fontSize:11, fontFamily:"JetBrains Mono,monospace" }}>v{app.version}</span></div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close analysis" style={{ background:"none", border:"none", color:"#64748B", cursor:"pointer", fontSize:18, lineHeight:1, padding:"0 4px" }} onMouseEnter={e=>e.target.style.color="#0F172A"} onMouseLeave={e=>e.target.style.color="#64748B"}>×</button>
        </div>
        <div style={{ padding:"15px 19px", display:"flex", flexDirection:"column", gap:10 }}>
          {loading ? (
            <div style={{ textAlign:"center", padding:"42px 0" }}><Dots/><div style={{ color:"#64748B", fontFamily:"JetBrains Mono,monospace", fontSize:12, marginTop:11 }}>Analyzing {cves.length} CVEs with AI…</div></div>
          ) : (
            <>
              {!ai && (
                <div style={{ background:"rgba(202,138,4,0.08)", border:"1px solid rgba(202,138,4,0.25)", borderRadius:8, padding:"9px 12px", fontSize:11.5, color:"#78350F", lineHeight:1.55 }}>
                  <strong style={{ fontFamily:"JetBrains Mono,monospace", fontSize:10.5 }}>Offline deterministic fallback · </strong>
                  {AI_ENABLED
                    ? "The AI proxy did not respond, so the guidance below was synthesized locally from CVSS and CISA KEV metadata."
                    : "No AI proxy is configured in this build (VITE_PROXY_URL / VITE_APP_TOKEN), so the guidance below is synthesized deterministically from local CVSS and KEV metadata."}
                </div>
              )}
              <div style={{ background:`${uc}0d`, border:`1px solid ${uc}33`, borderRadius:9, padding:"11px 13px" }}>
                <div style={{ color:uc, fontSize:9, fontFamily:"JetBrains Mono,monospace", letterSpacing:1.5, marginBottom:5, textTransform:"uppercase" }}>Risk Assessment</div>
                <p style={{ color:"rgba(15,23,42,0.78)", fontSize:13, lineHeight:1.65, margin:0 }}>{shown.riskSummary}</p>
              </div>
              {kevIds.length>0 && <div style={{ background:"rgba(220,38,38,0.07)", border:"1px solid rgba(220,38,38,0.22)", borderRadius:9, padding:"11px 13px", display:"flex", gap:9 }}>
                <span style={{ fontSize:16, flexShrink:0 }}>⚠️</span>
                <div><div style={{ color:"#DC2626", fontSize:9, fontFamily:"JetBrains Mono,monospace", letterSpacing:1.5, marginBottom:4, textTransform:"uppercase" }}>CISA KEV — Exploited Right Now</div><p style={{ color:"#475569", fontSize:12, margin:0, lineHeight:1.6 }}>{kevIds.length} vulnerabilit{kevIds.length===1?"y":"ies"} in {app.name} {kevIds.length===1?"is":"are"} confirmed in active use by real attackers.</p></div>
              </div>}
              <div style={{ background:"rgba(22,163,74,0.08)", border:"1px solid rgba(22,163,74,0.18)", borderRadius:9, padding:"11px 13px" }}>
                <div style={{ color:"#16A34A", fontSize:9, fontFamily:"JetBrains Mono,monospace", letterSpacing:1.5, marginBottom:5, textTransform:"uppercase" }}>Do This Now</div>
                <p style={{ color:"rgba(15,23,42,0.82)", fontSize:13, margin:0 }}>{shown.immediateAction}</p>
              </div>
              <div>
                <div style={{ color:"#64748B", fontSize:9, fontFamily:"JetBrains Mono,monospace", letterSpacing:1.5, marginBottom:7, textTransform:"uppercase" }}>Step-by-step Fix</div>
                {(shown.remediationSteps||[]).map((s,i) => <div key={i} style={{ display:"flex", gap:9, padding:"7px 11px", background:"rgba(15,23,42,0.025)", borderRadius:6, marginBottom:4 }}><span style={{ color:"#7c6ff7", fontFamily:"JetBrains Mono,monospace", fontSize:10, fontWeight:600, minWidth:18 }}>0{i+1}</span><span style={{ color:"#475569", fontSize:12, lineHeight:1.5 }}>{s}</span></div>)}
              </div>
              {shown.workarounds && <div><div style={{ color:"#64748B", fontSize:9, fontFamily:"JetBrains Mono,monospace", letterSpacing:1.5, marginBottom:5, textTransform:"uppercase" }}>If You Can't Update Now</div><div style={{ color:"#475569", fontSize:12, padding:"9px 12px", background:"rgba(15,23,42,0.025)", borderRadius:8, lineHeight:1.65 }}>{shown.workarounds}</div></div>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── PATCH ALL MODAL ─────────────────────────────────────────────────────────
const PATCH_STATUS = {
  pending:     { c:"#64748B", label:"Queued"      },
  patching:    { c:"#6D28D9", label:"Patching"    },
  done:        { c:"#16A34A", label:"Updated"     },
  needs_admin: { c:"#CA8A04", label:"Needs admin" },
  failed:      { c:"#DC2626", label:"Failed"      },
};
function PatchAllModal({ state, onClose, onRetry }) {
  const { items, running, summary } = state;
  // Escape must not abandon a run that is mid-flight.
  useEscapeKey(onClose, !running);
  const done = items.filter(i => i.status==="done" || i.status==="failed" || i.status==="needs_admin").length;
  const pct = Math.round((done/items.length)*100);
  return (
    <div style={{ position:"fixed", inset:0, background:"rgba(15,23,42,0.4)", zIndex:300, display:"flex", alignItems:"center", justifyContent:"center", padding:20, backdropFilter:"blur(10px)" }} onClick={running?undefined:onClose}>
      <div role="dialog" aria-modal="true" aria-label="Patch all applications"
        style={{ background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.12)", borderRadius:13, width:"100%", maxWidth:480, maxHeight:"86vh", display:"flex", flexDirection:"column" }} onClick={e=>e.stopPropagation()}>
        <div style={{ padding:"15px 19px", borderBottom:"1px solid rgba(15,23,42,0.08)", display:"flex", justifyContent:"space-between", alignItems:"center" }}>
          <div style={{ display:"flex", alignItems:"center", gap:10 }}>
            <div style={{ width:30, height:30, borderRadius:8, background:"rgba(124,111,247,0.15)", border:"1px solid rgba(124,111,247,0.3)", display:"flex", alignItems:"center", justifyContent:"center", color:"#6D28D9" }}><Icon name="download" size={16}/></div>
            <div>
              <div style={{ fontSize:14, fontWeight:600, color:"#0F172A" }}>Patch All</div>
              <div style={{ fontSize:11, color:"#64748B", fontFamily:"JetBrains Mono,monospace" }}>{running ? `Updating ${done+1} of ${items.length}…` : `${done} of ${items.length} processed`}</div>
            </div>
          </div>
          <button type="button" onClick={onClose} disabled={running} aria-label="Close" style={{ background:"none", border:"none", color:running?"#CBD5E1":"#64748B", cursor:running?"not-allowed":"pointer", fontSize:18, lineHeight:1, padding:"0 4px" }}>×</button>
        </div>
        <div style={{ padding:"13px 19px 4px" }}>
          <div role="progressbar" aria-valuemin={0} aria-valuemax={items.length} aria-valuenow={done}
            aria-label={`${done} of ${items.length} applications processed`}
            style={{ height:5, background:"rgba(15,23,42,0.06)", borderRadius:3, overflow:"hidden" }}>
            <div style={{ height:"100%", width:`${pct}%`, background:"linear-gradient(90deg,#8b7dff,#6d5ef0)", borderRadius:3, transition:"width 0.3s ease" }}/>
          </div>
        </div>
        <div style={{ padding:"10px 19px 6px", overflowY:"auto", display:"flex", flexDirection:"column", gap:4 }}>
          {items.map(it => {
            const m = PATCH_STATUS[it.status];
            return (
              <div key={it.name} style={{ display:"flex", alignItems:"center", gap:10, padding:"8px 11px", background:"rgba(15,23,42,0.025)", border:`1px solid ${it.status==="patching"?"rgba(124,111,247,0.3)":"rgba(15,23,42,0.06)"}`, borderRadius:7 }}>
                <span style={{ width:16, display:"flex", justifyContent:"center", flexShrink:0 }}>
                  {it.status==="patching" ? <Dots/>
                    : it.status==="done"        ? <span style={{ color:"#16A34A" }}><Icon name="check" size={15}/></span>
                    : it.status==="needs_admin" ? <span style={{ color:"#CA8A04" }}><Icon name="shieldalert" size={14}/></span>
                    : it.status==="failed"      ? <span style={{ color:"#DC2626", fontSize:13, fontWeight:700 }}>—</span>
                    : <span style={{ width:6, height:6, borderRadius:"50%", background:"#64748B" }}/>}
                </span>
                <div style={{ flex:1, minWidth:0 }}>
                  <div style={{ fontSize:12, color:"#0F172A", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{it.name}</div>
                  <div style={{ fontSize:10, color:"#64748B", fontFamily:"JetBrains Mono,monospace" }}>v{it.version} · {it.winget_id}</div>
                </div>
                <span style={{ fontSize:10, fontFamily:"JetBrains Mono,monospace", color:m.c, fontWeight:600, flexShrink:0 }}>{m.label}</span>
              </div>
            );
          })}
        </div>
        <div style={{ padding:"12px 19px 15px", borderTop:"1px solid rgba(15,23,42,0.08)", display:"flex", justifyContent:"space-between", alignItems:"center" }}>
          {running
            ? <span style={{ fontSize:11, color:"#64748B", fontFamily:"JetBrains Mono,monospace" }}>Patching sequentially — please wait…</span>
            : <span style={{ fontSize:12, fontFamily:"JetBrains Mono,monospace", color:"#475569" }}><span style={{ color:"#16A34A", fontWeight:700 }}>{summary?.ok||0} updated</span>{summary?.needsAdmin?<span style={{ color:"#CA8A04" }}> · {summary.needsAdmin} need admin</span>:null}{summary?.fail?<span style={{ color:"#DC2626" }}> · {summary.fail} failed</span>:null}</span>}
          <div style={{ display:"flex", gap:8 }}>
            {!running && summary?.needsAdmin>0 && <button type="button" onClick={onRetry} title="Re-run the apps that need administrator access — you'll be asked to approve" style={{ display:"flex", alignItems:"center", gap:6, background:"linear-gradient(135deg,#eab308,#ca8a04)", border:"none", color:"white", boxShadow:"0 4px 14px rgba(202,138,4,0.3)", padding:"7px 14px", borderRadius:7, cursor:"pointer", fontFamily:"inherit", fontWeight:600, fontSize:12 }}><Icon name="shieldalert" size={13}/>Retry {summary.needsAdmin} as admin ↗</button>}
            <button type="button" onClick={onClose} disabled={running} style={{ background:running?"rgba(15,23,42,0.05)":"linear-gradient(135deg,#8b7dff,#6d5ef0)", border:"none", color:running?"#94A3B8":"white", boxShadow:running?"none":"0 4px 14px rgba(109,94,240,0.35)", padding:"7px 18px", borderRadius:7, cursor:running?"not-allowed":"pointer", fontFamily:"inherit", fontWeight:600, fontSize:12 }}>{running?"Working…":"Done"}</button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ─── APP ROW ─────────────────────────────────────────────────────────────────
function AppRow({ app, cveResult, scanning, patching, needsAdmin, onScan, onPatch, onAI, kevSet, availableUpdates }) {
  const [expanded, setExpanded] = useState(false);
  const cves = cveResult?.cves||[];
  const filtered = cveResult?.filtered||0;
  const worst = [...cves].sort((a,b)=>sevOrd(a.severity)-sevOrd(b.severity))[0];
  const sev = worst ? worst.severity : cveResult ? "NONE" : null;
  const kevC = cves.filter(c=>kevSet.has(c.id)).length;
  // Compare whole package IDs. The previous version matched on the last dotted
  // segment, so "Adobe.Acrobat.Reader.64-bit" reduced to "64-bit" and lit up the
  // "UPDATE AVAIL" badge for every 64-bit package winget listed.
  const hasUpdate = !!app.winget_id && availableUpdates.some(id => String(id).toLowerCase() === app.winget_id.toLowerCase());
  const borderColor = sev && sev!=="NONE" ? SEV[sev].color+"44" : "rgba(15,23,42,0.1)";

  return (
    <div style={{ background:"rgba(15,23,42,0.025)", border:`1px solid ${borderColor}`, borderRadius:8, marginBottom:5, overflow:"hidden" }}>
      <div style={{ padding:"10px 14px", display:"flex", alignItems:"center", gap:10 }}>
        <div style={{ width:28, height:28, borderRadius:7, background:"rgba(15,23,42,0.05)", border:"1px solid rgba(15,23,42,0.08)", display:"flex", alignItems:"center", justifyContent:"center", fontSize:13, flexShrink:0 }}>{app.name[0]}</div>
        <div style={{ flex:1, minWidth:0 }}>
          <div style={{ fontSize:12, fontWeight:500, color:"#0F172A", display:"flex", alignItems:"center", gap:5, flexWrap:"wrap" }}>
            {app.name}
            {kevC>0 && <span style={{ background:"rgba(220,38,38,0.16)", color:"#DC2626", fontSize:8, padding:"1px 5px", borderRadius:3, fontFamily:"JetBrains Mono,monospace", fontWeight:800 }}>KEV ×{kevC}</span>}
            {hasUpdate && <span style={{ background:"rgba(124,111,247,0.12)", color:"#6D28D9", fontSize:8, padding:"1px 5px", borderRadius:3, fontFamily:"JetBrains Mono,monospace", fontWeight:700 }}>UPDATE AVAIL</span>}
          </div>
          <div style={{ fontSize:10, color:"#64748B", fontFamily:"JetBrains Mono,monospace", marginTop:1 }}>v{app.version} · {(app.publisher||"").split(" ").slice(0,2).join(" ")}</div>
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:6, flexShrink:0 }}>
          {cveResult && <><Badge level={sev}/><span style={{ fontSize:10, fontFamily:"JetBrains Mono,monospace", color:"#64748B", minWidth:13, textAlign:"center" }}>{cves.length}</span><button type="button" onClick={()=>setExpanded(e=>!e)} aria-expanded={expanded} aria-label={`${expanded?"Hide":"Show"} vulnerability details for ${app.name}`} style={{ background:"rgba(15,23,42,0.04)", border:"1px solid rgba(15,23,42,0.08)", color:"#64748B", width:21, height:21, borderRadius:5, cursor:"pointer", fontSize:9, display:"flex", alignItems:"center", justifyContent:"center" }}>{expanded?"▲":"▼"}</button></>}
          {cveResult && cves.length>0 && <button type="button" onClick={()=>onAI(app,cves)} aria-label={`AI remediation analysis for ${app.name}`} style={{ background:"rgba(124,111,247,0.1)", border:"1px solid rgba(124,111,247,0.3)", color:"#6D28D9", padding:"4px 8px", borderRadius:5, cursor:"pointer", fontSize:10, fontWeight:700, fontFamily:"JetBrains Mono,monospace" }}>AI ✦</button>}
          {cveResult && cves.length>0 && app.winget_id && (needsAdmin
            ? <button type="button" onClick={()=>onPatch(app,true)} disabled={patching} title="This app needs administrator access — you'll be asked to approve it" style={{ background:"rgba(202,138,4,0.12)", border:"1px solid rgba(202,138,4,0.4)", color:"#CA8A04", padding:"4px 9px", borderRadius:5, cursor:patching?"not-allowed":"pointer", fontSize:10, fontWeight:700, fontFamily:"JetBrains Mono,monospace", opacity:patching?0.6:1, whiteSpace:"nowrap" }}>{patching?<Dots/>:"Retry as admin ↗"}</button>
            : <button type="button" onClick={()=>onPatch(app,false)} disabled={patching} style={{ background:"rgba(22,163,74,0.1)", border:"1px solid rgba(22,163,74,0.26)", color:"#16A34A", padding:"4px 9px", borderRadius:5, cursor:patching?"not-allowed":"pointer", fontSize:10, fontWeight:700, fontFamily:"JetBrains Mono,monospace", opacity:patching?0.6:1 }}>{patching?<Dots/>:"Patch"}</button>)}
          {/* An app with findings but no package mapping used to show nothing at
              all here — the worst case being a KEV-flagged app that silently
              offered no action. Say why, and what to do instead. */}
          {cveResult && cves.length>0 && !app.winget_id && (
            <span title={`PatchGuard has no winget/Homebrew package mapping for “${app.name}”, so it can't update this one for you. Update it from inside the app, or from the publisher's website.`}
              style={{ display:"inline-flex", alignItems:"center", gap:4, background:"rgba(15,23,42,0.04)", border:"1px dashed rgba(15,23,42,0.18)", color:"#64748B", padding:"3px 8px", borderRadius:5, fontSize:9.5, fontWeight:700, fontFamily:"JetBrains Mono,monospace", whiteSpace:"nowrap", cursor:"help" }}>
              <Icon name="info" size={11}/>Update manually
            </span>
          )}
          {!cveResult && !scanning && <button type="button" onClick={()=>onScan(app)} aria-label={`Scan ${app.name} for vulnerabilities`} style={{ background:"rgba(124,111,247,0.1)", border:"1px solid rgba(124,111,247,0.3)", color:"#6D28D9", padding:"4px 11px", borderRadius:6, cursor:"pointer", fontSize:10, fontWeight:700, fontFamily:"JetBrains Mono,monospace" }}>Scan</button>}
          {scanning && <Dots/>}
        </div>
      </div>
      {expanded && cveResult && (
        <div style={{ borderTop:"1px solid rgba(15,23,42,0.05)", padding:"9px 14px 12px", background:"rgba(15,23,42,0.03)" }}>
          {!cves.length ? <span style={{ fontSize:11, color:"#16A34A", fontFamily:"JetBrains Mono,monospace" }}>{filtered>0 ? `✓ ${filtered} CVE${filtered>1?"s":""} found but none affect this install (v${app.version}).` : "✓ No CVEs found in NVD database."}</span>
            : [...cves].sort((a,b)=>b.score-a.score).map(cve => (
            <div key={cve.id} style={{ borderLeft:`2px solid ${SEV[cve.severity]?.color}`, paddingLeft:9, marginBottom:8, paddingBottom:8, borderBottom:"1px solid rgba(15,23,42,0.04)" }}>
              <div style={{ display:"flex", alignItems:"center", gap:6, flexWrap:"wrap", marginBottom:3 }}>
                <span style={{ fontFamily:"JetBrains Mono,monospace", fontSize:10, color:"#6D28D9", fontWeight:500 }}>{cve.id}</span>
                <Badge level={cve.severity} small/>
                {kevSet.has(cve.id) && <span style={{ background:"rgba(220,38,38,0.16)", color:"#DC2626", fontSize:8, padding:"1px 5px", borderRadius:3, fontFamily:"JetBrains Mono,monospace", fontWeight:800 }}>KEV</span>}
                {cve.versionMatch==="affected" && <span title={`Confirmed to affect v${app.version}`} style={{ background:"rgba(220,38,38,0.12)", color:"#DC2626", fontSize:8, padding:"1px 5px", borderRadius:3, fontFamily:"JetBrains Mono,monospace", fontWeight:700 }}>v{app.version} AFFECTED</span>}
                {cve.versionMatch==="unknown" && <span title="NVD didn't specify affected versions — may not apply to your install" style={{ background:"rgba(100,116,139,0.14)", color:"#64748B", fontSize:8, padding:"1px 5px", borderRadius:3, fontFamily:"JetBrains Mono,monospace", fontWeight:700 }}>VER?</span>}
                <span style={{ marginLeft:"auto", fontSize:10, fontFamily:"JetBrains Mono,monospace", color:"#64748B" }}>{cve.published}</span>
                {nvdUrlFor(cve.id) && <button type="button" onClick={()=>openExternal(nvdUrlFor(cve.id))}
                  title={`Open ${cve.id} on nvd.nist.gov`} aria-label={`Open ${cve.id} on the NVD website`}
                  style={{ background:"none", border:"none", padding:"0 2px", cursor:"pointer", color:"#6D28D9", fontSize:9, fontFamily:"JetBrains Mono,monospace", fontWeight:700 }}>NVD ↗</button>}
              </div>
              <ScoreBar score={cve.score}/>
              <p style={{ color:"#475569", fontSize:10, margin:"5px 0 0", lineHeight:1.5, display:"-webkit-box", WebkitLineClamp:2, WebkitBoxOrient:"vertical", overflow:"hidden" }}>{cve.description}</p>
            </div>
          ))}
          {cves.length>0 && filtered>0 && <div style={{ fontSize:10, color:"#16A34A", fontFamily:"JetBrains Mono,monospace", marginTop:2 }}>✓ {filtered} more CVE{filtered>1?"s":""} hidden — fixed in your version or a different product.</div>}
        </div>
      )}
    </div>
  );
}

// ─── MAIN ────────────────────────────────────────────────────────────────────
export default function PatchGuardPro() {
  const [settings,      setSettings]      = useState(null);
  const [installedApps, setInstalledApps] = useState([]);
  const [loadingApps,   setLoadingApps]   = useState(false);
  const [cveResults,    setCveResults]    = useState({});
  const [scanning,      setScanning]      = useState({});
  const [patching,      setPatching]      = useState({});
  const [patchStatus,   setPatchStatus]   = useState({});
  const [kevSet,        setKevSet]        = useState(new Set());
  const [kevLoading,    setKevLoading]    = useState(true);
  const [kevOk,         setKevOk]         = useState(true);
  const [availUpdates,  setAvailUpdates]  = useState([]);
  const [sysInfo,       setSysInfo]       = useState(null);
  const [tab,           setTab]           = useState("dashboard");
  const [aiTarget,      setAiTarget]      = useState(null);
  const [toasts,        setToasts]        = useState([]);
  const [scanAllProg,   setScanAllProg]   = useState(null);
  const [search,        setSearch]        = useState("");
  const [sortBy,        setSortBy]        = useState("severity");
  const [cveSearch,     setCveSearch]     = useState("");
  const [cveSev,        setCveSev]        = useState("ALL");
  const [patchAll,      setPatchAll]      = useState(null);
  const [restoredAt,   setRestoredAt]   = useState(null);
  const toastId = useRef(0);
  // Settings are read inside long-lived callbacks; a ref avoids stale closures.
  const settingsRef = useRef(null);
  useEffect(() => { settingsRef.current = settings; }, [settings]);
  // Same reason: committing a history row needs the results as they are *now*,
  // not as they were when the callback was created.
  const cveResultsRef = useRef({});
  useEffect(() => { cveResultsRef.current = cveResults; }, [cveResults]);
  const installedAppsRef = useRef([]);
  useEffect(() => { installedAppsRef.current = installedApps; }, [installedApps]);
  const kevSetRef = useRef(new Set());
  useEffect(() => { kevSetRef.current = kevSet; }, [kevSet]);
  // handleScanAll triggers auto-patch, and handlePatchAll is declared after it.
  // A ref breaks the cycle without hoisting either function out of the tree.
  const handlePatchAllRef = useRef(null);

  // OS notification, gated on the user's Settings toggles. Never throws.
  const osNotify = useCallback(async (kind, title, body) => {
    const s = settingsRef.current;
    if (!s) return;
    if (kind === "kev"      && !s.notify_on_kev)      return;
    if (kind === "critical" && !s.notify_on_critical) return;
    try { await invoke("send_notification", { title, body }); } catch {}
  }, []);

  const toast = useCallback((msg, color="#16A34A") => {
    const id = ++toastId.current;
    setToasts(t => [...t, { id, msg, color }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 3200);
  }, []);

  // Risk score from a result set. Used for the live dashboard reading and for
  // whatever gets written to disk, so the two can't disagree.
  const scoreOf = useCallback((results, kev) => {
    const all = Object.values(results).flatMap(r=>r.cves);
    const scanned = Object.keys(results).length;
    if (!scanned) return 0;
    const crit=all.filter(c=>c.severity==="CRITICAL").length, high=all.filter(c=>c.severity==="HIGH").length,
          med=all.filter(c=>c.severity==="MEDIUM").length, kevN=all.filter(c=>kev.has(c.id)).length;
    return Math.min(100, Math.round((crit*22+high*10+med*4+kevN*16)/scanned*2.8));
  }, []);

  // Append one History row. Reads through refs so it always sees the results as
  // they stand at the end of the run rather than at callback-creation time.
  const commitHistory = useCallback(() => {
    const results = cveResultsRef.current, apps = installedAppsRef.current, kev = kevSetRef.current;
    if (!Object.keys(results).length || !apps.length) return;
    saveScanResults(buildScanData({ cveResults:results, installedApps:apps, kevSet:kev, riskScore:scoreOf(results, kev) }), true).catch(()=>{});
  }, [scoreOf]);

  useEffect(() => {
    (async () => {
      const s = await loadSettings();
      setSettings(s);
      invoke("get_system_info").then(setSysInfo).catch(()=>{});
      fetchKEV().then(({ set, ok }) => {
        // A successful load always wins. A failed one must not wipe the KEV
        // flags restored from the last scan — the topbar badge already says
        // "KEV unavailable", so keeping the saved flags adds information
        // without implying the live catalog was checked.
        setKevSet(prev => (ok || !prev.size ? set : prev));
        setKevOk(ok); setKevLoading(false);
      });
      invoke("get_available_updates").then(setAvailUpdates).catch(()=>{});
      if (s.onboarding_complete) {
        // Every scan was already being written to disk and then ignored on the
        // next launch, so a user who scanned yesterday reopened the app to an
        // empty dashboard reading "0 scanned" and a risk score of 0. Restore it.
        try {
          const last = await loadLastScan();
          const { results, kevIds } = hydrateScanResults(last);
          if (Object.keys(results).length) {
            setCveResults(results);
            setRestoredAt(last.completed_at || last.started_at || null);
            // KEV flags were persisted with the scan; seed them so the restored
            // view is not blank while CISA's catalog is still downloading.
            if (kevIds.length) setKevSet(prev => (prev.size ? prev : new Set(kevIds)));
          }
        } catch {}
        handleScanApps();
        startScheduler(s.scan_interval_hours);
      }
    })();
    listen("tray-scan-requested", () => handleScanApps());
    listen("scheduled-scan-due",  () => handleScanAll());
    listen("tray-update-check",   () => invoke("check_for_updates").then(u => { if (u?.available) toast(`⬆ v${u.latest_version} available`, "#CA8A04"); }));
  }, []);

  const handleScanApps = useCallback(async () => {
    setLoadingApps(true);
    try { const r = await invoke("scan_installed_apps"); setInstalledApps(r.apps||[]); } catch {}
    setLoadingApps(false);
  }, []);

  const handleCVEScan = useCallback(async (app, quiet=false, batch=false) => {
    setScanning(s => ({ ...s, [app.name]:true }));
    const res = await fetchCVEs(app.name, app.version);
    setScanning(s => ({ ...s, [app.name]:false }));
    // On a throttle/network error, don't store a result — a missing scan is
    // honest ("still needs scanning"), a stored empty result is a false "SAFE".
    if (res.error) {
      toast(res.error==="rate_limited"
        ? `⏳ ${app.name}: NVD is rate-limiting — try again in a moment`
        : `⚠ ${app.name}: couldn't reach NVD, not scanned`, "#CA8A04");
      return res;
    }
    const { cves, filtered } = res;
    setCveResults(r => ({ ...r, [app.name]:{ cves, filtered, scannedAt:new Date().toISOString() } }));
    const kev = cves.filter(c=>kevSet.has(c.id)).length, crit = cves.filter(c=>c.severity==="CRITICAL").length;
    if (!quiet) {
      if (kev)  toast(`⚠ ${app.name}: ${kev} actively-exploited CVE${kev>1?"s":""}`, "#DC2626");
      else if (crit) toast(`! ${app.name}: ${crit} critical CVE${crit>1?"s":""}`, "#EA580C");
      else if (!cves.length && !res.cached) toast(filtered>0 ? `✓ ${app.name} — ${filtered} CVE${filtered>1?"s":""} don't affect v${app.version}` : `✓ ${app.name} — no CVEs found`);
      // In a batch the caller sends one summary notification instead of N.
      if (!batch) {
        if (kev)       osNotify("kev", "Actively exploited vulnerability", `${app.name} has ${kev} vulnerability${kev>1?"ies":"y"} attackers are using right now. Update it as soon as you can.`);
        else if (crit) osNotify("critical", "Critical vulnerability found", `${app.name} has ${crit} critical issue${crit>1?"s":""}. Open PatchGuard to update it.`);
      }
    }
    // A one-off scan is its own completed run; a batch commits once at the end.
    if (!batch) setTimeout(commitHistory, 0);
    return { ...res, kev, crit };
  }, [kevSet, toast, osNotify, commitHistory]);

  const handleScanAll = useCallback(async () => {
    // Rescan anything unscanned, restored from disk, or older than the CVE
    // cache window. Without the first two, "Scan All" was a dead button as soon
    // as a previous scan had been restored at launch.
    const stale = r => !r || r.restored || !r.scannedAt
      || (Date.now() - new Date(r.scannedAt).getTime()) > CVE_TTL;
    const pending = installedApps.filter(a => stale(cveResults[a.name]));
    if (!pending.length) {
      toast(installedApps.length ? "✓ Every app is already scanned and current" : "No apps to scan yet", "#16A34A");
      return;
    }
    setScanAllProg({ cur:0, total:pending.length });
    let throttled = 0, kevApps = 0, critApps = 0;
    for (let i=0; i<pending.length; i++) {
      const r = await handleCVEScan(pending[i], false, true);
      if (r?.error === "rate_limited") throttled++;
      if (r?.kev)       kevApps++;
      else if (r?.crit) critApps++;
      setScanAllProg({ cur:i+1, total:pending.length });
    }
    setScanAllProg(null);
    setRestoredAt(null);
    toast(throttled > 0
      ? `Scan done — ${throttled} app${throttled>1?"s":""} still rate-limited, retry shortly`
      : `✓ Scan complete — ${pending.length} app${pending.length===1?"":"s"} checked`, throttled>0?"#CA8A04":"#16A34A");
    // One summary notification for the whole batch, not one per app.
    if (kevApps)       osNotify("kev", "Actively exploited vulnerabilities", `${kevApps} app${kevApps>1?"s have":" has"} vulnerabilities attackers are using right now. Open PatchGuard to fix ${kevApps>1?"them":"it"}.`);
    else if (critApps) osNotify("critical", "Critical vulnerabilities found", `${critApps} app${critApps>1?"s need":" needs"} a security update. Open PatchGuard to review.`);
    // One History row for the whole run.
    commitHistory();
    // "Auto-patch on scan" was a Settings toggle nothing ever read. It now does
    // what it says: after a scan finds vulnerable, patchable apps, update them.
    // Called through a ref because handlePatchAll is declared further down.
    if (settingsRef.current?.auto_patch) {
      toast("Auto-patch is on — updating vulnerable apps…", "#6D28D9");
      await handlePatchAllRef.current?.();
    }
  }, [installedApps, cveResults, handleCVEScan, toast, osNotify, commitHistory]);

  // After a successful update: re-read the installed version (it changed on disk)
  // and re-check the app's CVEs, so a fixed app stops showing as vulnerable.
  const refreshAfterPatch = useCallback(async (names) => {
    if (!names.length) return;
    // Drop the stale pre-patch results so nothing lingers as vulnerable mid-recheck.
    setCveResults(r => { const n={...r}; names.forEach(nm => delete n[nm]); return n; });
    let apps = installedApps;
    try { const res = await invoke("scan_installed_apps"); if (res?.apps?.length) { apps = res.apps; setInstalledApps(res.apps); } } catch {}
    for (const nm of names) {
      const fresh = apps.find(a => a.name === nm);
      if (fresh) await handleCVEScan(fresh, true, true); // quiet + batched — one history row for the run
    }
    toast(`↻ Re-checked ${names.length} app${names.length>1?"s":""} after updating`, "#16A34A");
    commitHistory();
  }, [installedApps, handleCVEScan, toast, commitHistory]);

  const handlePatch = useCallback(async (app, elevated=false) => {
    setPatching(p => ({ ...p, [app.name]:true }));
    let patched = false;
    try {
      const r = await invoke("patch_app", { appName:app.name, wingetId:app.winget_id, elevated });
      if (r.success) { patched = true; toast(`✓ ${app.name} updated`, "#16A34A"); setPatchStatus(s => { const n={...s}; delete n[app.name]; return n; }); }
      else if (r.needs_elevation) { setPatchStatus(s => ({ ...s, [app.name]:"needs_admin" })); toast(`${app.name} needs administrator access`, "#CA8A04"); }
      else { setPatchStatus(s => { const n={...s}; delete n[app.name]; return n; }); toast(`${app.name}: ${r.message}`, "#CA8A04"); }
    } catch(e) { toast(`✗ Patch failed: ${e}`, "#DC2626"); }
    setPatching(p => ({ ...p, [app.name]:false }));
    if (patched) await refreshAfterPatch([app.name]);
  }, [toast, refreshAfterPatch]);

  // Run a list of {name,winget_id} through patch_app sequentially, updating the modal.
  // `elevated` is passed through so a follow-up "Retry as admin" pass can re-run only the
  // apps that came back needing elevation.
  const runPatchQueue = useCallback(async (targets, elevated) => {
    let ok=0, needsAdmin=0, fail=0; const done=[];
    for (const t of targets) {
      setPatchAll(p => p && ({ ...p, items:p.items.map(it => it.name===t.name ? { ...it, status:"patching" } : it) }));
      setPatching(pp => ({ ...pp, [t.name]:true }));
      let status="failed", message="";
      try {
        const r = await invoke("patch_app", { appName:t.name, wingetId:t.winget_id, elevated });
        message = r?.message || "";
        status = r?.success ? "done" : r?.needs_elevation ? "needs_admin" : "failed";
      } catch(e) { message = String(e); }
      status==="done" ? (ok++, done.push(t.name)) : status==="needs_admin" ? needsAdmin++ : fail++;
      setPatchStatus(s => { const n={...s}; if (status==="needs_admin") n[t.name]="needs_admin"; else delete n[t.name]; return n; });
      setPatchAll(p => p && ({ ...p, items:p.items.map(it => it.name===t.name ? { ...it, status, message } : it) }));
      setPatching(pp => ({ ...pp, [t.name]:false }));
    }
    return { ok, needsAdmin, fail, done };
  }, []);

  // Queue every patchable, vulnerable app and run them with a progress modal.
  const handlePatchAll = useCallback(async () => {
    const candidates = installedApps.filter(a => a.winget_id && cveResults[a.name]?.cves?.length>0);
    if (!candidates.length) { toast("No patchable vulnerable apps to update", "#CA8A04"); return; }
    const items = candidates.map(a => ({ name:a.name, version:a.version, winget_id:a.winget_id, status:"pending", message:"" }));
    setPatchAll({ items, running:true, summary:null });
    const { ok, needsAdmin, fail, done } = await runPatchQueue(items, false);
    setPatchAll(p => p && ({ ...p, running:false, summary:{ ok, needsAdmin, fail, total:items.length } }));
    toast(`Patch All — ${ok} updated${needsAdmin?`, ${needsAdmin} need admin`:""}${fail?`, ${fail} failed`:""}`, (needsAdmin||fail)?"#CA8A04":"#16A34A");
    if (done.length) await refreshAfterPatch(done);
  }, [installedApps, cveResults, toast, runPatchQueue, refreshAfterPatch]);

  useEffect(() => { handlePatchAllRef.current = handlePatchAll; }, [handlePatchAll]);

  // "Retry as admin" — re-run only the apps that came back needing elevation.
  const handleRetryElevated = useCallback(async () => {
    const targets = (patchAll?.items || []).filter(it => it.status==="needs_admin")
      .map(it => ({ name:it.name, winget_id:it.winget_id }));
    if (!targets.length) return;
    setPatchAll(p => p && ({ ...p, running:true, summary:null }));
    const { ok, needsAdmin, fail, done } = await runPatchQueue(targets, true);
    setPatchAll(p => {
      if (!p) return p;
      const doneCount = p.items.filter(it => it.status==="done").length;
      return { ...p, running:false, summary:{ ok:doneCount, needsAdmin, fail, total:p.items.length } };
    });
    toast(ok>0 ? `✓ ${ok} updated as administrator` : "Elevated update didn't complete", ok>0?"#16A34A":"#CA8A04");
    if (done.length) await refreshAfterPatch(done);
  }, [patchAll, toast, runPatchQueue, refreshAfterPatch]);

  const handleOnboardingComplete = useCallback(async (cfg) => {
    const merged = { ...defaultSettings(), ...cfg, onboarding_complete:true };
    await saveSettings(merged); setSettings(merged);
    if (merged.scan_interval_hours>0) startScheduler(merged.scan_interval_hours);
    handleScanApps();
  }, [handleScanApps]);

  // Keep the on-disk snapshot current after every result change, but do NOT
  // append to history here — that is one row per completed run (see
  // commitHistory), not one row per app.
  useEffect(() => {
    const entries = Object.values(cveResults);
    if (!entries.length || !installedApps.length) return;
    // Nothing new: this is exactly what we just read off disk at startup.
    if (entries.every(r => r.restored)) return;
    saveScanResults(buildScanData({ cveResults, installedApps, kevSet, riskScore:scoreOf(cveResults, kevSet) }), false).catch(()=>{});
  }, [cveResults, installedApps, kevSet, scoreOf]);

  // Derived stats
  const allCVEs = Object.values(cveResults).flatMap(r=>r.cves);
  const scanned = Object.keys(cveResults).length;
  const critC=allCVEs.filter(c=>c.severity==="CRITICAL").length, highC=allCVEs.filter(c=>c.severity==="HIGH").length,
        medC=allCVEs.filter(c=>c.severity==="MEDIUM").length, lowC=allCVEs.filter(c=>c.severity==="LOW").length,
        kevExp=allCVEs.filter(c=>kevSet.has(c.id)).length;
  const riskScore = scoreOf(cveResults, kevSet);
  // True while some rows are still the restored snapshot rather than a fresh
  // lookup — the dashboard says so instead of presenting stale data as current.
  const showingRestored = !!restoredAt && Object.values(cveResults).some(r => r.restored);
  // Nothing scanned is NOT the same as nothing found. A green "SECURE 0" on a
  // device that has never been checked is the most misleading thing this
  // dashboard could say, and it is the same failure mode as the KEV bug in the
  // README: an absence of data rendered as an assurance.
  const unscored = scanned === 0;
  const dial = deriveRiskDial({ scanned, kevLoading, kevOk, riskScore });
  const riskColor = dial.color;
  const riskLabel = dial.label;

  const filteredApps = installedApps
    .filter(a => !search || a.name.toLowerCase().includes(search.toLowerCase()))
    .sort((a,b) => {
      if (sortBy==="severity") return sevOrd(cveResults[a.name]?.cves?.[0]?.severity??"ZZZ") - sevOrd(cveResults[b.name]?.cves?.[0]?.severity??"ZZZ");
      if (sortBy==="cves")     return (cveResults[b.name]?.cves?.length||0) - (cveResults[a.name]?.cves?.length||0);
      return a.name.localeCompare(b.name);
    });

  const topVulnApps = installedApps.filter(a=>cveResults[a.name]?.cves?.length>0)
    .sort((a,b)=>Math.max(...(cveResults[b.name]?.cves?.map(c=>c.score)||[0]))-Math.max(...(cveResults[a.name]?.cves?.map(c=>c.score)||[0])))
    .slice(0,4);

  // CVE Explorer rows carry their owning app so search/filter needs no lookup.
  const cveRows = installedApps.flatMap(a => (cveResults[a.name]?.cves||[]).map(c => ({ ...c, appName:a.name })));
  const cveFilterActive = cveSearch.trim()!=="" || cveSev!=="ALL";
  const cveFiltered = cveRows.filter(row => {
    if (cveSev==="KEV") { if (!kevSet.has(row.id)) return false; }
    else if (cveSev!=="ALL" && row.severity!==cveSev) return false;
    const q = cveSearch.trim().toLowerCase();
    if (q && !`${row.id} ${row.appName} ${row.description}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const cveSevCount = s => s==="KEV" ? cveRows.filter(r=>kevSet.has(r.id)).length : s==="ALL" ? cveRows.length : cveRows.filter(r=>r.severity===s).length;
  const patchableCount = installedApps.filter(a => a.winget_id && cveResults[a.name]?.cves?.length>0).length;

  const r=46, circ=2*Math.PI*r;

  if (settings===null) return <div style={{ background:"#F5F7FB", minHeight:"100vh" }}/>;
  if (!settings.onboarding_complete) return <Onboarding onComplete={handleOnboardingComplete}/>;

  return (
    <div style={{ "--acc":"#7c6ff7", "--acc2":"rgba(124,111,247,0.15)", minHeight:"100vh", backgroundColor:"#F5F7FB", backgroundImage:"radial-gradient(900px 500px at 12% -8%, rgba(124,111,247,0.10), transparent 60%), radial-gradient(700px 500px at 100% 0%, rgba(80,120,255,0.06), transparent 55%)", color:"#0F172A", fontFamily:"'Nunito Sans',system-ui,sans-serif", display:"flex", flexDirection:"column" }}>
      <style>{`
        *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-thumb{background:rgba(15,23,42,0.1);border-radius:2px}
        @keyframes pg-pulse{0%,100%{opacity:.2;transform:scale(.75)}50%{opacity:1;transform:scale(1.2)}}
        @keyframes pg-fadein{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
        @keyframes pg-slidein{from{opacity:0;transform:translateX(14px)}to{opacity:1;transform:translateX(0)}}
        @keyframes pg-shimmer{0%,100%{opacity:.55}50%{opacity:1}}
        @media (prefers-reduced-motion: reduce){*{animation:none!important;transition:none!important}}
        button{transition:opacity 0.12s,filter 0.12s}button:hover:not(:disabled){filter:brightness(1.15)}
        a{text-decoration:none}
        :focus:not(:focus-visible){outline:none}
        :focus-visible{outline:2px solid #6D28D9;outline-offset:2px;border-radius:6px}
      `}</style>

      {/* TOASTS */}
      <div role="status" aria-live="polite" aria-atomic="false" style={{ position:"fixed", top:12, right:12, zIndex:500, display:"flex", flexDirection:"column", gap:5, pointerEvents:"none" }}>
        {toasts.map(n => <div key={n.id} style={{ background:"#F1F4F9", border:`1px solid ${n.color}44`, borderRadius:7, padding:"7px 12px", fontSize:11, color:n.color, fontFamily:"JetBrains Mono,monospace", fontWeight:500, animation:"pg-slidein 0.18s ease", maxWidth:260, boxShadow:`0 4px 16px ${n.color}18` }}>{n.msg}</div>)}
      </div>

      {aiTarget && <AIModal app={aiTarget.app} cves={aiTarget.cves} kevSet={kevSet} onClose={()=>setAiTarget(null)}/>}
      {patchAll && <PatchAllModal state={patchAll} onClose={()=>setPatchAll(null)} onRetry={handleRetryElevated}/>}

      {/* LAYOUT */}
      <div style={{ display:"flex", flex:1, overflow:"hidden" }}>
        {/* SIDEBAR */}
        <div style={{ width:54, background:"#FFFFFF", borderRight:"1px solid rgba(15,23,42,0.08)", display:"flex", flexDirection:"column", alignItems:"center", padding:"14px 0", gap:2, flexShrink:0 }}>
          <div style={{ marginBottom:16, display:"flex", alignItems:"center", justifyContent:"center" }}><LogoMark size={30} glow/></div>
          {[{id:"dashboard",tip:"Dashboard"},{id:"apps",tip:"Apps"},{id:"cves",tip:"CVE Explorer"},{id:"history",tip:"History"},{id:"intel",tip:"Threat Intel"},{id:"help",tip:"Help"},{id:"settings",tip:"Settings"}].map(t => (
            <button key={t.id} type="button" onClick={()=>setTab(t.id)} aria-label={t.tip} aria-current={tab===t.id?"page":undefined} title={t.tip}
              style={{ width:36, height:36, borderRadius:8, border:"none", display:"flex", alignItems:"center", justifyContent:"center", cursor:"pointer", background:tab===t.id?"rgba(124,111,247,0.18)":"transparent", color:tab===t.id?"#6D28D9":"#64748B", position:"relative", transition:"all 0.15s", padding:0 }}
              onMouseEnter={e=>{if(tab!==t.id)e.currentTarget.style.background="rgba(15,23,42,0.06)";e.currentTarget.querySelector(".tip").style.opacity="1"}}
              onMouseLeave={e=>{if(tab!==t.id)e.currentTarget.style.background="transparent";e.currentTarget.querySelector(".tip").style.opacity="0"}}>
              <Icon name={NAV_ICON[t.id]} size={19}/>
              {tab===t.id && <span style={{ position:"absolute", left:-7, top:8, bottom:8, width:3, borderRadius:2, background:"#7c6ff7" }}/>}
              <span className="tip" style={{ position:"absolute", left:44, background:"#F1F4F9", border:"1px solid rgba(15,23,42,0.2)", borderRadius:6, padding:"4px 9px", fontSize:11, fontWeight:500, whiteSpace:"nowrap", color:"#0F172A", opacity:0, transition:"opacity 0.1s", zIndex:99, pointerEvents:"none" }}>{t.tip}</span>
            </button>
          ))}
          {/* Was a permanently-green "LIVE" lamp that tracked nothing. It now
              reflects whether the threat feeds actually loaded, so it can't
              reassure the user about a state the app never checked. */}
          {(() => {
            const feed = kevLoading ? { c:"#64748B", t:"SYNC",     tip:"Loading CISA's actively-exploited catalog…" }
                       : kevOk      ? { c:"#16A34A", t:"LIVE",     tip:`Threat feeds live — ${kevSet.size.toLocaleString()} KEV entries loaded` }
                                    : { c:"#CA8A04", t:"DEGRADED", tip:"CISA KEV catalog unavailable — apps can't be checked against the actively-exploited list" };
            return (
              <div title={feed.tip} style={{ marginTop:"auto", display:"flex", flexDirection:"column", alignItems:"center", gap:4 }}>
                <div style={{ width:6, height:6, borderRadius:"50%", background:feed.c, boxShadow:`0 0 5px ${feed.c}88` }}/>
                <span style={{ fontSize:8, fontFamily:"JetBrains Mono,monospace", color:feed.c, writingMode:"vertical-rl", transform:"rotate(180deg)", letterSpacing:1 }}>{feed.t}</span>
              </div>
            );
          })()}
        </div>

        {/* MAIN */}
        <div style={{ flex:1, display:"flex", flexDirection:"column", overflow:"hidden" }}>
          {/* TOPBAR */}
          <div style={{ height:48, background:"#FFFFFF", borderBottom:"1px solid rgba(15,23,42,0.1)", display:"flex", alignItems:"center", padding:"0 20px", gap:10, flexShrink:0 }}>
            <div style={{ display:"flex", alignItems:"center", gap:13 }}>
              <LogoWordmark size={15}/>
              <div style={{ width:1, height:26, background:"rgba(15,23,42,0.12)" }}/>
              <div>
                <div style={{ fontSize:13, fontWeight:600, color:"#0F172A" }}>{{dashboard:"Dashboard",apps:"Applications",cves:"CVE Explorer",history:"Scan History",intel:"Threat Intel",help:"Help",settings:"Settings"}[tab]}</div>
                {/* Deliberately no hostname or username here: "Alex-MacBook-Pro"
                    identifies the owner in every screenshot and support ticket,
                    and nothing in the product needed it. */}
                <div style={{ fontSize:11, color:"#64748B", fontFamily:"JetBrains Mono,monospace" }}>
                  {sysInfo ? `${sysInfo.os_version} · ${sysInfo.arch}` : "Detecting system…"} · {installedApps.length} app{installedApps.length===1?"":"s"}
                </div>
              </div>
            </div>
            {critC>0 && <div style={{ display:"flex", alignItems:"center", gap:5, padding:"3px 9px", borderRadius:20, background:"rgba(220,38,38,0.12)", border:"1px solid rgba(220,38,38,0.28)", fontSize:10, fontWeight:500, fontFamily:"JetBrains Mono,monospace", color:"#DC2626", marginLeft:8 }}><span style={{ width:5, height:5, borderRadius:"50%", background:"currentColor", display:"inline-block" }}/>{critC} critical</div>}
            <div style={{ marginLeft:"auto", display:"flex", gap:8, alignItems:"center" }}>
              <div title={!kevLoading && !kevOk ? "Couldn't load CISA's actively-exploited list — apps can't be checked against it right now" : undefined} style={{ display:"flex", alignItems:"center", gap:5, padding:"3px 9px", borderRadius:20, background:(!kevLoading&&!kevOk)?"rgba(202,138,4,0.12)":"rgba(22,163,74,0.1)", border:`1px solid ${(!kevLoading&&!kevOk)?"rgba(202,138,4,0.35)":"rgba(22,163,74,0.2)"}`, fontSize:10, fontFamily:"JetBrains Mono,monospace", color:(!kevLoading&&!kevOk)?"#CA8A04":"#16A34A" }}><span style={{ width:5, height:5, borderRadius:"50%", background:"currentColor", display:"inline-block" }}/>{kevLoading?"Loading…":kevOk?`KEV ${kevSet.size.toLocaleString()}`:"KEV unavailable"}<InfoTip term="KEV" size={12} onLearnMore={()=>setTab("help")}/></div>
              <button type="button" onClick={handleScanAll} disabled={!!scanAllProg} style={{ padding:"5px 12px", borderRadius:6, border:"1px solid rgba(15,23,42,0.2)", background:"transparent", color:"#475569", fontFamily:"'Nunito Sans',system-ui,sans-serif", fontSize:11, fontWeight:500, cursor:"pointer", opacity:scanAllProg?0.5:1 }}>⟳ Scan All</button>
              <button type="button" onClick={handlePatchAll} disabled={patchableCount===0 || patchAll?.running} title={patchableCount===0?"Scan apps first to find patchable updates":`Patch ${patchableCount} app${patchableCount===1?"":"s"}`} style={{ display:"flex", alignItems:"center", gap:6, padding:"5px 12px", borderRadius:6, border:"none", background:patchableCount===0?"rgba(15,23,42,0.05)":"linear-gradient(135deg,#8b7dff,#6d5ef0)", boxShadow:patchableCount===0?"none":"0 4px 14px rgba(109,94,240,0.35)", color:patchableCount===0?"#94A3B8":"white", fontFamily:"'Nunito Sans',system-ui,sans-serif", fontSize:11, fontWeight:600, cursor:patchableCount===0?"not-allowed":"pointer" }}><Icon name="download" size={13}/>Patch All{patchableCount>0?` · ${patchableCount}`:""}</button>
            </div>
          </div>

          {/* CONTENT */}
          <div style={{ flex:1, overflowY:"auto", padding:"20px max(20px, calc((100% - 1380px) / 2))", scrollbarWidth:"thin", scrollbarColor:"rgba(15,23,42,0.1) transparent" }}>

            {/* ── DASHBOARD ── */}
            {tab==="dashboard" && (
              <div style={{ animation:"pg-fadein 0.25s ease" }}>
                {showingRestored && (
                  <div style={{ display:"flex", alignItems:"center", gap:11, background:"#FFFFFF", border:"1px solid rgba(124,111,247,0.3)", borderRadius:10, padding:"11px 14px", marginBottom:12 }}>
                    <span style={{ color:"#6D28D9", display:"flex", flexShrink:0 }}><Icon name="clock" size={17}/></span>
                    <div style={{ flex:1, minWidth:0 }}>
                      <div style={{ fontSize:12.5, color:"#0F172A", fontWeight:600 }}>Showing your last saved scan</div>
                      <div style={{ fontSize:11, color:"#64748B", marginTop:1 }}>
                        From {new Date(restoredAt).toLocaleString("en-US",{ month:"short", day:"numeric", hour:"numeric", minute:"2-digit" })} — new vulnerabilities are published daily, so run a scan to bring this up to date.
                      </div>
                    </div>
                    <button type="button" onClick={handleScanAll} disabled={!!scanAllProg} style={{ flexShrink:0, background:"rgba(124,111,247,0.12)", border:"1px solid rgba(124,111,247,0.35)", color:"#6D28D9", padding:"6px 13px", borderRadius:7, cursor:scanAllProg?"not-allowed":"pointer", fontFamily:"inherit", fontWeight:600, fontSize:11.5, opacity:scanAllProg?0.55:1 }}>Rescan</button>
                  </div>
                )}
                <div style={{ display:"grid", gridTemplateColumns:"240px 1fr", gap:12, marginBottom:12 }}>
                  <div style={{ background:"#FFFFFF", border:`1px solid ${(dial.state==="degraded"||riskScore>40)?riskColor+"33":"rgba(15,23,42,0.1)"}`, borderRadius:10, padding:"18px 20px", display:"flex", flexDirection:"column", alignItems:"center", gap:8 }}>
                    <div style={{ fontSize:9, fontFamily:"JetBrains Mono,monospace", color:"#64748B", letterSpacing:2, textTransform:"uppercase", alignSelf:"flex-start", display:"flex", alignItems:"center", gap:5 }}>System Risk<InfoTip term="RISK" onLearnMore={()=>setTab("help")}/></div>
                    <div style={{ position:"relative", width:106, height:106 }}>
                      {dial.progressValue !== null ? (
                        <progress value={dial.progressValue} max={100} aria-label="System risk score" aria-valuetext={dial.ariaLabel}
                          style={{ position:"absolute", width:1, height:1, overflow:"hidden", clip:"rect(0 0 0 0)", whiteSpace:"nowrap", border:0 }}/>
                      ) : (
                        <span role="status" aria-label={dial.ariaLabel}
                          style={{ position:"absolute", width:1, height:1, overflow:"hidden", clip:"rect(0 0 0 0)", whiteSpace:"nowrap" }}/>
                      )}
                      <svg width={106} height={106} viewBox="0 0 106 106" aria-hidden="true">
                        <circle cx={53} cy={53} r={r} fill="none" stroke="rgba(15,23,42,0.06)" strokeWidth={8}/>
                        <circle cx={53} cy={53} r={r} fill="none" stroke={riskColor} strokeWidth={8}
                          strokeDasharray={circ} strokeDashoffset={circ*(1-dial.ringRatio)}
                          strokeLinecap="round" transform="rotate(-90 53 53)"
                          style={{ filter:`drop-shadow(0 0 5px ${riskColor}55)` }}/>
                        <text x={53} y={49} textAnchor="middle" fill={dial.state!=="scored"?"#94A3B8":"#0F172A"} fontSize={22} fontWeight={600} fontFamily="JetBrains Mono,monospace">{dial.displayValue}</text>
                        <text x={53} y={63} textAnchor="middle" fill={riskColor} fontSize={7} fontWeight={600} fontFamily="JetBrains Mono,monospace" letterSpacing={1.3}>{riskLabel}</text>
                        <text x={53} y={75} textAnchor="middle" fill="rgba(15,23,42,0.28)" fontSize={7} fontFamily="JetBrains Mono,monospace">{scanned}/{installedApps.length} scanned</text>
                      </svg>
                    </div>
                    <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:6, width:"100%" }}>
                      {[{l:"Total CVEs",v:unscored?"–":allCVEs.length,c:unscored?"#94A3B8":"#6D28D9",tip:"CVE",
                         title:unscored?"No apps scanned yet":`${allCVEs.length} findings across ${scanned} scanned app${scanned===1?"":"s"}`},
                        {l:"KEV",v:unscored||!kevOk?"–":kevExp,c:unscored||!kevOk?"#94A3B8":kevExp?"#DC2626":"#16A34A",tip:"KEV",
                         title:unscored?"No apps scanned yet":!kevOk?"CISA's actively-exploited catalog couldn't be loaded, so this can't be counted — it is unknown, not zero":`${kevExp} finding${kevExp===1?"":"s"} on CISA's actively-exploited list`}
                       ].map(s=><div key={s.l} title={s.title} style={{ background:"#F1F4F9",borderRadius:7,padding:"7px 9px" }}><div style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:1,textTransform:"uppercase",display:"flex",alignItems:"center",gap:4 }}>{s.l}{s.tip&&<InfoTip term={s.tip} size={11} onLearnMore={()=>setTab("help")}/>}</div><div style={{ fontSize:19,fontWeight:600,fontFamily:"JetBrains Mono,monospace",color:s.c }}>{s.v}</div></div>)}
                    </div>
                  </div>
                  <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gridTemplateRows:"1fr 1fr", gap:8 }}>
                    {[{l:"Critical",v:unscored?"–":critC,c:unscored?"#94A3B8":"#DC2626"},{l:"High",v:unscored?"–":highC,c:unscored?"#94A3B8":"#EA580C"},{l:"Medium",v:unscored?"–":medC,c:unscored?"#94A3B8":"#CA8A04"},{l:"Low",v:unscored?"–":lowC,c:unscored?"#94A3B8":"#0284C7"},{l:"At Risk",v:unscored?"–":Object.values(cveResults).filter(r=>r.cves.some(c=>["CRITICAL","HIGH"].includes(c.severity))).length,c:unscored?"#94A3B8":"#EA580C"},{l:"Clean",v:unscored?"–":Object.values(cveResults).filter(r=>r.cves.length===0).length,c:unscored?"#94A3B8":"#16A34A"},{l:"Updates",v:availUpdates.length,c:"#6D28D9"},{l:"Unscanned",v:installedApps.length-scanned,c:"#64748B"}].map(s=>(
                      <div key={s.l} style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:8,padding:"10px 12px" }}>
                        <div style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:1,textTransform:"uppercase",marginBottom:4 }}>{s.l}</div>
                        <div style={{ fontSize:22,fontWeight:600,fontFamily:"JetBrains Mono,monospace",color:s.c }}>{s.v}</div>
                      </div>
                    ))}
                  </div>
                </div>
                {unscored && !scanAllProg && installedApps.length>0 && (
                  <div style={{ marginBottom:12 }}>
                    <EmptyState icon="search" title="Nothing has been scanned yet"
                      body={`PatchGuard found ${installedApps.length} installed app${installedApps.length===1?"":"s"} but hasn't checked any of them against NVD and CISA KEV. Until it does, this dashboard can't tell you whether you're safe — only that it doesn't know.`}
                      action="Run the first scan" onAction={handleScanAll}/>
                  </div>
                )}
                {topVulnApps.length>0 && (
                  <div style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:10,padding:"13px 15px",marginBottom:12 }}>
                    <div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:2,textTransform:"uppercase",marginBottom:10 }}>Most Vulnerable</div>
                    <div style={{ display:"grid",gridTemplateColumns:"repeat(2,1fr)",gap:8 }}>
                      {topVulnApps.map(app=>{
                        const mx=Math.max(...cveResults[app.name].cves.map(c=>c.score),0);
                        const sev=mx>=9?"CRITICAL":mx>=7?"HIGH":mx>=4?"MEDIUM":"LOW";
                        return <div key={app.name} style={{ background:"rgba(15,23,42,0.025)",border:`1px solid ${SEV[sev].color}33`,borderRadius:8,padding:"9px 11px" }}>
                          <div style={{ display:"flex",justifyContent:"space-between",marginBottom:5 }}><span style={{ fontSize:11,fontWeight:500,color:"#0F172A",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",flex:1 }}>{app.name}</span><Badge level={sev} small/></div>
                          <ScoreBar score={mx}/>
                        </div>;
                      })}
                    </div>
                  </div>
                )}
                <div style={{ display:"flex",gap:8 }}>
                  <button type="button" onClick={handleScanAll} disabled={!!scanAllProg} style={{ background:"linear-gradient(135deg,#8b7dff,#6d5ef0)",border:"none",color:"white",boxShadow:"0 4px 14px rgba(109,94,240,0.35)",padding:"9px 20px",borderRadius:7,cursor:scanAllProg?"not-allowed":"pointer",fontFamily:"inherit",fontWeight:600,fontSize:12,opacity:scanAllProg?0.6:1 }}>{scanAllProg?`Scanning ${scanAllProg.cur}/${scanAllProg.total}…`:"⟳  Full Scan"}</button>
                  <button type="button" onClick={()=>setTab("apps")} style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#475569",padding:"9px 16px",borderRadius:7,cursor:"pointer",fontFamily:"inherit",fontWeight:500,fontSize:12 }}>View All Apps →</button>
                  {scanAllProg && <div style={{ flex:1,maxWidth:180,background:"rgba(15,23,42,0.05)",borderRadius:2,height:3,overflow:"hidden",alignSelf:"center" }}><div style={{ height:"100%",background:"linear-gradient(90deg,#8b7dff,#6d5ef0)",width:`${(scanAllProg.cur/scanAllProg.total)*100}%`,transition:"width 0.3s ease" }}/></div>}
                </div>

                {/* GET PROTECTED + PROTECTION STATUS */}
                <div style={{ display:"grid", gridTemplateColumns:"1.15fr 1fr", gap:12, marginTop:12 }}>
                  <div style={{ background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderRadius:10, padding:"14px 16px" }}>
                    <div style={{ fontSize:9, fontFamily:"JetBrains Mono,monospace", color:"#64748B", letterSpacing:2, textTransform:"uppercase", marginBottom:6 }}>Get Protected</div>
                    {[
                      { icon:"search",   title:"Run a full scan",        desc:`Check all ${installedApps.length} installed apps against NVD + CISA KEV`, status: scanned>0?`${scanned}/${installedApps.length} scanned`:"Not started", done: installedApps.length>0 && scanned>=installedApps.length, onClick: handleScanAll },
                      { icon:"alert",    title:"Review vulnerabilities", desc:"Triage findings by severity in Apps and the CVE Explorer",                status: allCVEs.length>0?`${allCVEs.length} found`:"—",            done:false, onClick:()=>setTab("cves") },
                      { icon:"download", title:"Patch outdated apps",     desc:"One-click winget / brew updates for vulnerable apps",                    status: patchableCount>0?`${patchableCount} ready`:"—",       done:false, onClick: patchableCount>0?handlePatchAll:()=>setTab("apps") },
                    ].map((s,i,arr)=>(
                      <button type="button" key={s.title} onClick={s.onClick} style={{ width:"100%", textAlign:"left", display:"flex", alignItems:"center", gap:12, padding:"11px 6px", background:"none", border:"none", borderBottom:i<arr.length-1?"1px solid rgba(15,23,42,0.06)":"none", cursor:"pointer" }}>
                        <div style={{ width:34, height:34, borderRadius:9, flexShrink:0, display:"flex", alignItems:"center", justifyContent:"center", background:s.done?"rgba(22,163,74,0.1)":"rgba(124,111,247,0.1)", border:`1px solid ${s.done?"rgba(22,163,74,0.28)":"rgba(124,111,247,0.25)"}`, color:s.done?"#16A34A":"#6D28D9" }}><Icon name={s.done?"check":s.icon} size={17}/></div>
                        <div style={{ flex:1, minWidth:0 }}>
                          <div style={{ fontSize:13, fontWeight:500, color:"#0F172A" }}>{s.title}</div>
                          <div style={{ fontSize:11, color:"#64748B", marginTop:1 }}>{s.desc}</div>
                        </div>
                        <span style={{ fontSize:10, fontFamily:"JetBrains Mono,monospace", fontWeight:600, color:s.done?"#16A34A":"#64748B", flexShrink:0 }}>{s.status}</span>
                      </button>
                    ))}
                  </div>
                  <div style={{ background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderRadius:10, padding:"14px 16px" }}>
                    <div style={{ fontSize:9, fontFamily:"JetBrains Mono,monospace", color:"#64748B", letterSpacing:2, textTransform:"uppercase", marginBottom:12 }}>Protection Status</div>
                    <div style={{ marginBottom:14 }}>
                      <div style={{ display:"flex", justifyContent:"space-between", marginBottom:6 }}><span style={{ fontSize:11, color:"#475569" }}>Scan coverage</span><span style={{ fontSize:11, fontFamily:"JetBrains Mono,monospace", color:scanned>=installedApps.length&&installedApps.length>0?"#16A34A":"#6D28D9" }}>{scanned}/{installedApps.length}</span></div>
                      <div style={{ height:6, background:"rgba(15,23,42,0.06)", borderRadius:3, overflow:"hidden" }}><div style={{ height:"100%", width:`${installedApps.length?Math.round(scanned/installedApps.length*100):0}%`, background:"linear-gradient(90deg,#7c6ff7,#16A34A)", borderRadius:3, transition:"width 0.3s ease" }}/></div>
                    </div>
                    {[
                      { label:"CISA KEV feed", val:kevLoading?"Loading…":kevOk?`${kevSet.size.toLocaleString()} entries`:"Unavailable", c:kevLoading?"#64748B":kevOk?"#16A34A":"#CA8A04" },
                      { label:"NIST NVD",      val:"Live",                                                       c:"#16A34A" },
                      // Don't advertise "Secure proxy" in a build that has no
                      // proxy configured — the point of this panel is that a
                      // green row means the control is actually in place.
                      { label:"AI remediation",val:AI_ENABLED?"Secure proxy":"Not configured",                    c:AI_ENABLED?"#16A34A":"#64748B" },
                      { label:"Updates waiting",val:`${availUpdates.length}`,                                     c:availUpdates.length?"#CA8A04":"#16A34A" },
                    ].map((row,i,arr)=>(
                      <div key={row.label} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"9px 0", borderBottom:i<arr.length-1?"1px solid rgba(15,23,42,0.06)":"none" }}>
                        <span style={{ fontSize:12, color:"#475569" }}>{row.label}</span>
                        <span style={{ display:"flex", alignItems:"center", gap:6, fontSize:11, fontFamily:"JetBrains Mono,monospace", color:row.c }}><span style={{ width:5, height:5, borderRadius:"50%", background:"currentColor", display:"inline-block" }}/>{row.val}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* ── APPS ── */}
            {tab==="apps" && (
              <div style={{ animation:"pg-fadein 0.25s ease" }}>
                <div style={{ display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:14,gap:10,flexWrap:"wrap" }}>
                  <div><h2 style={{ fontSize:17,fontWeight:600,letterSpacing:"-0.3px" }}>Applications</h2><p style={{ color:"#64748B",fontSize:12,marginTop:2 }}>{installedApps.length} installed · <span style={{ color:"#6D28D9" }}>AI ✦</span> for remediation</p></div>
                  <div style={{ display:"flex",gap:7 }}>
                    <input type="search" aria-label="Search installed applications" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search…" style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#0F172A",padding:"6px 11px",borderRadius:6,fontFamily:"JetBrains Mono,monospace",fontSize:11,width:160 }}/>
                    <select aria-label="Sort applications by" value={sortBy} onChange={e=>setSortBy(e.target.value)} style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#475569",padding:"6px 10px",borderRadius:6,fontFamily:"JetBrains Mono,monospace",fontSize:11,cursor:"pointer" }}>
                      <option value="severity">Severity</option><option value="cves">CVE Count</option><option value="name">Name</option>
                    </select>
                    <button type="button" onClick={handleScanAll} disabled={!!scanAllProg} style={{ background:"linear-gradient(135deg,#8b7dff,#6d5ef0)",border:"none",color:"white",boxShadow:"0 4px 14px rgba(109,94,240,0.35)",padding:"6px 14px",borderRadius:6,cursor:"pointer",fontFamily:"inherit",fontWeight:600,fontSize:11,opacity:scanAllProg?0.6:1 }}>{scanAllProg?`${scanAllProg.cur}/${scanAllProg.total}`:"Scan All"}</button>
                  </div>
                </div>
                {scanAllProg && <div style={{ marginBottom:10,background:"rgba(15,23,42,0.04)",borderRadius:2,height:3,overflow:"hidden" }}><div style={{ height:"100%",background:"linear-gradient(90deg,#8b7dff,#6d5ef0)",width:`${(scanAllProg.cur/scanAllProg.total)*100}%`,transition:"width 0.3s ease" }}/></div>}
                {loadingApps && installedApps.length===0 ? <SkeletonRows n={7}/> : <>
                  {filteredApps.map(app => <AppRow key={app.name} app={app} cveResult={cveResults[app.name]} scanning={scanning[app.name]} patching={patching[app.name]} needsAdmin={patchStatus[app.name]==="needs_admin"} onScan={handleCVEScan} onPatch={handlePatch} onAI={(a,c)=>setAiTarget({app:a,cves:c})} kevSet={kevSet} availableUpdates={availUpdates}/>)}
                  {filteredApps.length===0 && (installedApps.length===0
                    ? <EmptyState icon="apps" title="No applications found"
                        body="PatchGuard reads your installed software from the Windows registry, /Applications and Homebrew on macOS, or dpkg on Linux. If you expected to see apps here, the inventory may not have finished — run it again."
                        action="Refresh inventory" onAction={handleScanApps}/>
                    : <EmptyState icon="search" title="No matches"
                        body={`None of your ${installedApps.length} installed apps match “${search}”.`}
                        action="Clear search" onAction={()=>setSearch("")}/>)}
                </>}
              </div>
            )}

            {/* ── CVE EXPLORER ── */}
            {tab==="cves" && (
              <div style={{ animation:"pg-fadein 0.25s ease" }}>
                <div style={{ display:"flex",alignItems:"flex-start",justifyContent:"space-between",gap:12,flexWrap:"wrap",marginBottom:13 }}>
                  <div><h2 style={{ fontSize:17,fontWeight:600,letterSpacing:"-0.3px" }}>CVE Explorer</h2><p style={{ color:"#64748B",fontSize:12,marginTop:2 }}>{cveFilterActive?`${cveFiltered.length} of ${cveRows.length} shown`:`${allCVEs.length} vulnerabilities`} · {scanned} apps scanned</p></div>
                  {allCVEs.length>0 && <input type="search" aria-label="Search vulnerabilities by CVE ID, application or description" value={cveSearch} onChange={e=>setCveSearch(e.target.value)} placeholder="Search CVE · app · text…" style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#0F172A",padding:"6px 11px",borderRadius:6,fontFamily:"JetBrains Mono,monospace",fontSize:11,width:210 }}/>}
                </div>
                {allCVEs.length>0 && (
                  <div style={{ display:"flex",gap:6,marginBottom:14,flexWrap:"wrap" }}>
                    {[["ALL","All"],["CRITICAL","Critical"],["HIGH","High"],["MEDIUM","Medium"],["LOW","Low"],["KEV","⚠ KEV"]].map(([v,label])=>{
                      const active=cveSev===v, col=v==="ALL"?"#6D28D9":v==="KEV"?"#DC2626":SEV[v]?.color||"#6D28D9";
                      return <button type="button" key={v} aria-pressed={active} onClick={()=>setCveSev(v)} style={{ background:active?`${col}1f`:"rgba(15,23,42,0.03)",border:`1px solid ${active?col+"66":"rgba(15,23,42,0.08)"}`,color:active?col:"#64748B",padding:"5px 11px",borderRadius:6,cursor:"pointer",fontSize:11,fontFamily:"JetBrains Mono,monospace",fontWeight:active?700:500,display:"flex",gap:5,alignItems:"center" }}>{label}<span style={{ opacity:0.7,fontSize:10 }}>{cveSevCount(v)}</span></button>;
                    })}
                  </div>
                )}
                {allCVEs.length===0 ? <div style={{ textAlign:"center",padding:60,color:"#64748B",fontFamily:"JetBrains Mono,monospace",fontSize:12,border:"1px dashed rgba(15,23,42,0.1)",borderRadius:10 }}>Run scans in the Apps tab to populate this view.</div> : (
                  <>
                    {!cveFilterActive && allCVEs.some(c=>kevSet.has(c.id)) && (
                      <div style={{ marginBottom:16 }}>
                        <div style={{ display:"flex",alignItems:"center",gap:6,marginBottom:8 }}><div style={{ width:2,height:12,background:"#DC2626",borderRadius:1 }}/><span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#DC2626",fontWeight:700,letterSpacing:1.5,textTransform:"uppercase" }}>Actively Exploited — CISA KEV</span></div>
                        {installedApps.map(app=>(cveResults[app.name]?.cves||[]).filter(c=>kevSet.has(c.id)).map(cve=>(
                          <div key={cve.id} style={{ background:"rgba(220,38,38,0.06)",border:"1px solid rgba(220,38,38,0.16)",borderLeft:"3px solid #DC2626",borderRadius:8,padding:"10px 13px",marginBottom:5 }}>
                            <div style={{ display:"flex",gap:7,alignItems:"center",flexWrap:"wrap",marginBottom:4 }}>
                              <span style={{ fontFamily:"JetBrains Mono,monospace",fontSize:10,color:"#6D28D9",fontWeight:500 }}>{cve.id}</span>
                              <Badge level={cve.severity} small/>
                              <span style={{ background:"rgba(220,38,38,0.16)",color:"#DC2626",fontSize:8,padding:"1px 5px",borderRadius:3,fontFamily:"JetBrains Mono,monospace",fontWeight:800 }}>⚠ KEV</span>
                              <span style={{ fontSize:11,color:"#475569" }}>{app.name}</span>
                              <span style={{ marginLeft:"auto",fontFamily:"JetBrains Mono,monospace",fontSize:10,color:"#DC2626",fontWeight:600 }}>{cve.score}</span>
                            </div>
                            <p style={{ fontSize:11,color:"#475569",lineHeight:1.5,margin:0,display:"-webkit-box",WebkitLineClamp:2,WebkitBoxOrient:"vertical",overflow:"hidden" }}>{cve.description}</p>
                          </div>
                        )))}
                      </div>
                    )}
                    <div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:1.5,textTransform:"uppercase",marginBottom:8 }}>{cveFilterActive?"Filtered Results — By Score":"All CVEs — By Score"}</div>
                    <div style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:9,overflow:"hidden" }}>
                      <div style={{ display:"grid",gridTemplateColumns:"130px 62px 130px 1fr 36px",gap:8,padding:"8px 12px",background:"rgba(15,23,42,0.025)",borderBottom:"1px solid rgba(15,23,42,0.06)" }}>
                        {["ID","Severity","App","Description","CVSS"].map(h=><span key={h} style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",fontWeight:500,letterSpacing:0.5,textTransform:"uppercase",display:"inline-flex",alignItems:"center",gap:4 }}>{h}{h==="ID"&&<InfoTip term="CVE" size={11} onLearnMore={()=>setTab("help")}/>}{h==="CVSS"&&<InfoTip term="CVSS" size={11} onLearnMore={()=>setTab("help")}/>}</span>)}
                      </div>
                      {cveFiltered.length===0 ? <div style={{ padding:"26px 12px",textAlign:"center",color:"#64748B",fontFamily:"JetBrains Mono,monospace",fontSize:11 }}>No CVEs match this filter.</div> :
                       [...cveFiltered].sort((a,b)=>b.score-a.score).map((row,i)=>(
                        <div key={`${row.id}-${row.appName}-${i}`} style={{ display:"grid",gridTemplateColumns:"130px 62px 130px 1fr 36px",gap:8,alignItems:"center",padding:"7px 12px",borderBottom:"1px solid rgba(15,23,42,0.04)",fontSize:10,borderLeft:`2px solid ${SEV[row.severity]?.color}` }}>
                          <span style={{ fontFamily:"JetBrains Mono,monospace",color:"#6D28D9",fontWeight:500 }}>{row.id}</span>
                          <Badge level={row.severity} small/>
                          <span style={{ color:"#475569",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>{row.appName}</span>
                          <span style={{ color:"#64748B",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>{row.description}</span>
                          <div style={{ display:"flex",gap:4,alignItems:"center",justifyContent:"flex-end" }}>
                            {kevSet.has(row.id)&&<span style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#DC2626",fontWeight:800 }}>KEV</span>}
                            <span style={{ fontFamily:"JetBrains Mono,monospace",fontWeight:600,color:SEV[row.severity]?.color }}>{row.score}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}

            {/* ── HISTORY ── */}
            {tab==="history" && <History notify={toast}/>}

            {/* ── HELP (Glossary + Stay Safe) ── */}
            {tab==="help" && <Help/>}

            {/* ── INTEL ── */}
            {tab==="intel" && (
              <div style={{ animation:"pg-fadein 0.25s ease" }}>
                <div style={{ marginBottom:18 }}><h2 style={{ fontSize:17,fontWeight:600,letterSpacing:"-0.3px" }}>Threat Intelligence</h2><p style={{ color:"#64748B",fontSize:12,marginTop:2 }}>Live feeds · All data local · No telemetry</p></div>
                <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:10,marginBottom:12 }}>
                  {[{icon:"landmark",title:"CISA KEV Catalog",sub:"KNOWN EXPLOITED VULNERABILITIES",body:kevOk?`CISA's catalog tracks CVEs confirmed weaponized by real attackers. Your system has ${kevExp} exposure${kevExp!==1?"s":""} out of ${kevSet.size.toLocaleString()} total entries.`:"CISA's catalog couldn't be loaded, so apps can't be checked against the actively-exploited list right now. Severity scores are unaffected. It retries on next launch.",stats:[{l:"Total KEV",v:kevLoading?"…":kevOk?kevSet.size.toLocaleString():"—",c:kevOk?"#DC2626":"#CA8A04"},{l:"Your Exposure",v:kevOk?kevExp:"—",c:!kevOk?"#CA8A04":kevExp?"#DC2626":"#16A34A"}]},
                   {icon:"database",title:"NIST NVD",sub:"NATIONAL VULNERABILITY DATABASE",body:"All CVE data is queried live from the NVD. CVSS v3.1 scores, CWE weakness codes, and publication dates included. No local database needed.",stats:[{l:"CVEs Found",v:allCVEs.length,c:"#6D28D9"},{l:"Apps Scanned",v:scanned,c:"#16A34A"}]},
                   {icon:"sparkle",title:"AI Remediation Proxy",sub:AI_ENABLED?"SECURE PROXY · GEMINI / CLAUDE":"OFFLINE RULE FALLBACK · NO PROXY CONFIGURED",
                    body:AI_ENABLED
                      ? "Remediation analysis routes through a Cloudflare Worker supporting Google Gemini (gemini-2.5-flash) and Anthropic Claude — origin-checked, token-authenticated, rate-limited, and given its system prompt server-side. Provider API keys never touch this app."
                      : "No proxy URL or app token was supplied at build time, so live LLM calls are disabled and the modal synthesizes deterministic local guidance from CVSS and KEV metadata instead.",
                    stats:[{l:"Rate Limit",v:AI_ENABLED?"20 / hr":"—",c:AI_ENABLED?"#16A34A":"#64748B"},{l:"Key Exposed",v:"Never",c:"#16A34A"}]},
                   {icon:"download",title:"winget / brew",sub:"ONE-CLICK PATCHING",body:"Package IDs pass a strict character allowlist and cannot begin with '-', so they can never be read as a flag. Updates are executed directly — no shell is involved on any path. --disable-interactivity prevents UAC prompt injection; captured stdout is capped at 4 KB.",stats:[{l:"Validation",v:"Strict",c:"#16A34A"},{l:"Shell Safe",v:"Yes",c:"#16A34A"}]},
                  ].map(c=>(
                    <div key={c.title} style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:10,padding:"15px" }}>
                      <div style={{ display:"flex",alignItems:"center",gap:9,marginBottom:10 }}>
                        <div style={{ width:30,height:30,borderRadius:7,background:"rgba(124,111,247,0.1)",border:"1px solid rgba(124,111,247,0.25)",display:"flex",alignItems:"center",justifyContent:"center",color:"#6D28D9",flexShrink:0 }}><Icon name={c.icon} size={16}/></div>
                        <div><div style={{ fontSize:12,fontWeight:600,color:"#0F172A" }}>{c.title}</div><div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:0.8,textTransform:"uppercase",marginTop:1 }}>{c.sub}</div></div>
                      </div>
                      <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:6,marginBottom:10 }}>
                        {c.stats.map(s=><div key={s.l} style={{ background:"#F1F4F9",borderRadius:7,padding:"7px 9px" }}><div style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:1,textTransform:"uppercase",marginBottom:3 }}>{s.l}</div><div style={{ fontSize:16,fontWeight:600,fontFamily:"JetBrains Mono,monospace",color:s.c }}>{s.v}</div></div>)}
                      </div>
                      <p style={{ fontSize:11,color:"#475569",lineHeight:1.65 }}>{c.body}</p>
                    </div>
                  ))}
                </div>
                <div style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:10,padding:"14px 16px" }}>
                  <div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:2,textTransform:"uppercase",marginBottom:10 }}>CVSS Severity Reference</div>
                  <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:8 }}>
                    {[{s:"CRITICAL",r:"9–10",d:"Remote code execution. Patch immediately."},{s:"HIGH",r:"7–8.9",d:"Significant breach risk. Patch within days."},{s:"MEDIUM",r:"4–6.9",d:"Moderate risk. Patch soon."},{s:"LOW",r:"0.1–3.9",d:"Minimal impact. Next window."}].map(g=>(
                      <div key={g.s} style={{ background:"rgba(15,23,42,0.025)",border:`1px solid ${SEV[g.s].color}28`,borderRadius:8,padding:"10px 11px" }}>
                        <div style={{ display:"flex",justifyContent:"space-between",marginBottom:5 }}><Badge level={g.s} small/><span style={{ fontFamily:"JetBrains Mono,monospace",fontSize:9,color:SEV[g.s].color }}>{g.r}</span></div>
                        <p style={{ fontSize:11,color:"#475569",lineHeight:1.55 }}>{g.d}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* ── SETTINGS ── */}
            {tab==="settings" && settings && <SettingsPanel settings={{ ...settings, winget_available:sysInfo?.winget_available, brew_available:sysInfo?.brew_available }} onSettingsChange={s=>setSettings(s)} notify={toast}/>}

            <div style={{ marginTop:24,paddingTop:12,borderTop:"1px solid rgba(15,23,42,0.04)",display:"flex",justifyContent:"space-between" }}>
              <span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"rgba(15,23,42,0.2)" }}>NIST NVD · CISA KEV · GEMINI / CLAUDE PROXY</span>
              <span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"rgba(15,23,42,0.2)" }}>PATCHGUARD PRO v{APP_VERSION}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
