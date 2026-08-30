import { useState } from "react";
import { saveSettings, clearAllData, checkForUpdates, startScheduler, APP_VERSION } from "../hooks/useStorage.js";

// A real switch, not a clickable div: keyboard-operable and announced correctly
// by a screen reader.
function Toggle({ value, onChange, label, sub }) {
  return (
    <button
      type="button" role="switch" aria-checked={value}
      onClick={() => onChange(!value)}
      style={{ width:"100%",textAlign:"left",font:"inherit",background:"none",border:"none",display:"flex",justifyContent:"space-between",alignItems:"center",gap:14,padding:"12px 0",borderBottom:"1px solid rgba(15,23,42,0.05)",cursor:"pointer",color:"inherit" }}
    >
      <span>
        <span style={{ display:"block",fontSize:13,color:"#0F172A",fontWeight:500 }}>{label}</span>
        {sub && <span style={{ display:"block",fontSize:11,color:"#64748B",marginTop:2,fontFamily:"JetBrains Mono,monospace" }}>{sub}</span>}
      </span>
      <span aria-hidden="true" style={{ width:36,height:20,borderRadius:10,background:value?"#7c6ff7":"rgba(15,23,42,0.1)",position:"relative",transition:"background 0.2s",flexShrink:0,display:"block" }}>
        <span style={{ position:"absolute",top:3,left:value?19:3,width:14,height:14,borderRadius:"50%",background:"white",transition:"left 0.2s",display:"block" }}/>
      </span>
    </button>
  );
}

function Section({ title, children }) {
  return (
    <div style={{ marginBottom:22 }}>
      <div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:2,marginBottom:10,textTransform:"uppercase" }}>{title}</div>
      <div style={{ background:"rgba(15,23,42,0.025)",border:"1px solid rgba(15,23,42,0.1)",borderRadius:10,padding:"4px 16px" }}>{children}</div>
    </div>
  );
}

export default function SettingsPanel({ settings, onSettingsChange, notify }) {
  const [local, setLocal]         = useState(settings);
  const [dirty, setDirty]         = useState(false);
  const [updateInfo, setUpdate]   = useState(null);
  const [checking, setChecking]   = useState(false);
  const [clearConfirm, setCC]     = useState(false);
  const [nvdKey, setNvdKey]       = useState(() => (typeof localStorage !== "undefined" ? localStorage.getItem("pg_nvd_key") || "" : ""));

  const upd = (k, v) => { setLocal(s => ({ ...s, [k]: v })); setDirty(true); };
  // NVD key lives in localStorage (not the synced settings), read live by the scanner.
  const saveNvdKey = v => { setNvdKey(v); try { v.trim() ? localStorage.setItem("pg_nvd_key", v.trim()) : localStorage.removeItem("pg_nvd_key"); } catch {} };

  const handleSave = async () => {
    await saveSettings(local);
    if (local.scan_interval_hours !== settings.scan_interval_hours) await startScheduler(local.scan_interval_hours);
    onSettingsChange(local); setDirty(false); notify("✓ Settings saved");
  };

  const handleUpdate = async () => {
    setChecking(true);
    const info = await checkForUpdates(); setUpdate(info); setChecking(false);
    // Never claim "you're up to date" for a build with no release channel — the
    // whole point of an update check in a security tool is that its answer is
    // trustworthy. See UPDATE_REPO in src-tauri/src/lib.rs.
    if (info?.configured === false) notify("Update checks aren't configured in this build", "#CA8A04");
    else if (info?.available)       notify(`v${info.latest_version} is available`, "#CA8A04");
    else if (info?.latest_version)  notify("✓ You're on the latest version");
    else                            notify("Couldn't reach the update server", "#CA8A04");
  };

  const handleClear = async () => {
    if (!clearConfirm) { setCC(true); setTimeout(() => setCC(false), 4000); return; }
    await clearAllData(); setCC(false); notify("✓ Scan history cleared", "#CA8A04");
  };

  const intervals = [{label:"Every 6 hours",v:6},{label:"Every 12 hours",v:12},{label:"Every 24 hours",v:24},{label:"Every 3 days",v:72},{label:"Every week",v:168},{label:"Manual only",v:0}];

  return (
    <div style={{ maxWidth:620,animation:"fadeup 0.25s ease",fontFamily:"'Nunito Sans',system-ui,sans-serif",color:"#0F172A" }}>
      <style>{`@keyframes fadeup{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}`}</style>
      <div style={{ marginBottom:20 }}>
        <h2 style={{ fontSize:18,fontWeight:600,letterSpacing:"-0.3px" }}>Settings</h2>
        <p style={{ color:"#64748B",fontSize:12,marginTop:3 }}>Configure scanning, alerts, and app behavior.</p>
      </div>

      <Section title="Scanning">
        <div style={{ padding:"12px 0",borderBottom:"1px solid rgba(15,23,42,0.05)" }}>
          <div style={{ fontSize:13,color:"#0F172A",fontWeight:500,marginBottom:8 }}>Background Scan Frequency</div>
          <div style={{ display:"flex",gap:6,flexWrap:"wrap" }}>
            {intervals.map(o => (
              <button key={o.v} onClick={() => upd("scan_interval_hours", o.v)} style={{ background:local.scan_interval_hours===o.v?"rgba(124,111,247,0.15)":"rgba(15,23,42,0.03)",border:`1px solid ${local.scan_interval_hours===o.v?"rgba(124,111,247,0.45)":"rgba(15,23,42,0.1)"}`,color:local.scan_interval_hours===o.v?"#6D28D9":"#64748B",padding:"5px 11px",borderRadius:6,cursor:"pointer",fontSize:11,fontFamily:"JetBrains Mono,monospace",fontWeight:500 }}>
                {o.label}
              </button>
            ))}
          </div>
        </div>
        <Toggle value={local.auto_patch} onChange={v => upd("auto_patch",v)} label="Auto-patch on scan" sub="Silently run winget/brew upgrades when vulnerabilities are found"/>
      </Section>

      <Section title="Scan Speed (optional)">
        <div style={{ padding:"12px 0" }}>
          <label htmlFor="pg-nvd-key" style={{ display:"block",fontSize:13,color:"#0F172A",fontWeight:500,marginBottom:4 }}>NVD API key</label>
          <div style={{ fontSize:11,color:"#64748B",marginBottom:9,lineHeight:1.55 }}>Without a key, scans are paced to ~1 app every 6 seconds to respect NVD's free rate limit. A free key speeds scanning up roughly 8×. Get one at <span style={{ fontFamily:"JetBrains Mono,monospace",color:"#6D28D9" }}>nvd.nist.gov/developers/request-an-api-key</span> — it's stored only on this device.</div>
          <input id="pg-nvd-key" type="password" autoComplete="off" spellCheck={false} value={nvdKey} onChange={e => saveNvdKey(e.target.value)} placeholder="Paste your NVD API key (optional)"
            style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.12)",color:"#0F172A",padding:"8px 12px",borderRadius:7,fontFamily:"JetBrains Mono,monospace",fontSize:12,width:"100%",outline:"none" }}/>
          {nvdKey.trim() && <div style={{ fontSize:11,color:"#16A34A",marginTop:6,fontFamily:"JetBrains Mono,monospace" }}>✓ Key saved — faster scanning enabled</div>}
        </div>
      </Section>

      <Section title="Notifications">
        <Toggle value={local.notify_on_critical} onChange={v => upd("notify_on_critical",v)} label="Critical CVEs (CVSS 9.0+)" sub="OS notification immediately when found"/>
        <Toggle value={local.notify_on_kev}      onChange={v => upd("notify_on_kev",v)}      label="CISA KEV matches"           sub="Alert when a CVE is on the actively-exploited list"/>
      </Section>

      <Section title="Updates">
        <div style={{ padding:"12px 0",display:"flex",justifyContent:"space-between",alignItems:"center" }}>
          <div>
            <div style={{ fontSize:13,color:"#0F172A",fontWeight:500 }}>PatchGuard Pro</div>
            <div style={{ fontSize:11,fontFamily:"JetBrains Mono,monospace",color:"#64748B",marginTop:2 }}>
              {!updateInfo                     ? `v${APP_VERSION}`
                : updateInfo.configured === false ? <span style={{ color:"#CA8A04" }}>v{APP_VERSION} · no release channel in this build</span>
                : updateInfo.available            ? <span style={{ color:"#CA8A04" }}>v{updateInfo.latest_version} available</span>
                : updateInfo.latest_version       ? <span style={{ color:"#16A34A" }}>v{APP_VERSION} · up to date</span>
                :                                   <span style={{ color:"#CA8A04" }}>v{APP_VERSION} · update server unreachable</span>}
            </div>
          </div>
          <button onClick={handleUpdate} disabled={checking} style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#475569",padding:"7px 14px",borderRadius:7,cursor:"pointer",fontFamily:"inherit",fontSize:11,fontWeight:500,opacity:checking?0.5:1 }}>
            {checking ? "Checking…" : "Check Now"}
          </button>
        </div>
      </Section>

      <Section title="Data">
        <div style={{ padding:"12px 0",display:"flex",justifyContent:"space-between",alignItems:"center" }}>
          <div>
            <div style={{ fontSize:13,color:"#475569" }}>Clear scan history</div>
            <div style={{ fontSize:11,fontFamily:"JetBrains Mono,monospace",color:"#64748B",marginTop:2 }}>Removes all stored scan results. Settings are preserved.</div>
          </div>
          <button onClick={handleClear} style={{ background:clearConfirm?"rgba(220,38,38,0.09)":"rgba(15,23,42,0.03)",border:`1px solid ${clearConfirm?"rgba(220,38,38,0.35)":"rgba(15,23,42,0.08)"}`,color:clearConfirm?"#DC2626":"#64748B",padding:"7px 14px",borderRadius:7,cursor:"pointer",fontFamily:"inherit",fontSize:11,fontWeight:500 }}>
            {clearConfirm ? "Confirm clear?" : "Clear Data"}
          </button>
        </div>
      </Section>

      {dirty && (
        <div style={{ position:"sticky",bottom:16,background:"#FFFFFF",border:"1px solid rgba(124,111,247,0.35)",borderRadius:9,padding:"11px 15px",display:"flex",justifyContent:"space-between",alignItems:"center",boxShadow:"0 8px 24px rgba(15,23,42,0.14)" }}>
          <span style={{ fontSize:12,color:"#64748B",fontFamily:"JetBrains Mono,monospace" }}>Unsaved changes</span>
          <div style={{ display:"flex",gap:8 }}>
            <button onClick={() => { setLocal(settings); setDirty(false); }} style={{ background:"rgba(15,23,42,0.04)",border:"1px solid rgba(15,23,42,0.1)",color:"#475569",padding:"7px 14px",borderRadius:7,cursor:"pointer",fontFamily:"inherit",fontSize:11 }}>Discard</button>
            <button onClick={handleSave} style={{ background:"linear-gradient(135deg,#8b7dff,#6d5ef0)",border:"none",color:"white",boxShadow:"0 4px 14px rgba(109,94,240,0.35)",padding:"7px 18px",borderRadius:7,cursor:"pointer",fontFamily:"inherit",fontWeight:600,fontSize:12 }}>Save Settings</button>
          </div>
        </div>
      )}
    </div>
  );
}
