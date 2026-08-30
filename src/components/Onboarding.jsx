import { useState } from "react";
import { LogoMark, LogoWordmark } from "./Logo.jsx";
import { Icon } from "./Icons.jsx";

const STEPS = [
  { id:"welcome", title:"Welcome to PatchGuard Pro", sub:"Your personal security watchdog", icon:"shield",
    body:"PatchGuard scans your installed apps against the NIST NVD vulnerability database and CISA's actively-exploited list, then tells you exactly what to patch. Setup takes 60 seconds.", cta:"Get Started" },
  { id:"how", title:"How it works", sub:"Three steps, always running", icon:"gear", cta:"Continue",
    bullets:[{icon:"search",title:"Scan",desc:"Reads your installed apps directly from the Windows registry or macOS — no manual entry."},{icon:"globe",title:"Check",desc:"Queries NIST NVD for CVEs and cross-references CISA's known-exploited list in real time."},{icon:"download",title:"Fix",desc:"One-click patching via winget (Windows) or Homebrew (macOS), or opens the vendor update page."}]},
  { id:"interval", title:"How often should we scan?", sub:"PatchGuard runs silently in the background", icon:"clock", cta:"Continue",
    choices:[{label:"Every 6 hours",value:6,badge:"Most Secure"},{label:"Every 24 hours",value:24,badge:"Recommended"},{label:"Every week",value:168},{label:"Manual only",value:0}]},
  { id:"notifications", title:"What should we alert you about?", sub:"OS notifications — no spam", icon:"bell", cta:"Continue",
    toggles:[{key:"notify_on_critical",label:"Critical vulnerabilities (CVSS 9.0+)",def:true},{key:"notify_on_kev",label:"Actively-exploited CVEs (CISA KEV)",def:true}]},
  { id:"ready", title:"You're all set", sub:"Your first scan starts when you continue", icon:"check",
    body:"PatchGuard will inventory your installed apps and check each one against NVD and CISA KEV. It stays available in your system tray, and you can drill into any single app from the Applications tab.", cta:"Open Dashboard" },
];

const S = { "--bg":"#F5F7FB","--bg1":"#FFFFFF","--bg2":"#F1F4F9","--line":"rgba(15,23,42,0.08)","--line2":"rgba(15,23,42,0.12)","--txt":"#0F172A","--txt2":"#475569","--txt3":"#64748B","--acc":"#7c6ff7","--acc2":"rgba(124,111,247,0.15)" };

export default function Onboarding({ onComplete }) {
  const [step, setStep] = useState(0);
  const [cfg, setCfg]   = useState({ scan_interval_hours: 24, notify_on_critical: true, notify_on_kev: true });
  const cur = STEPS[step], isLast = step === STEPS.length - 1;

  const next = () => { if (isLast) onComplete(cfg); else setStep(s => s + 1); };

  return (
    <div style={{ position:"fixed",inset:0,background:S["--bg"],display:"flex",alignItems:"center",justifyContent:"center",padding:20,fontFamily:"'Nunito Sans',system-ui,sans-serif",color:S["--txt"],zIndex:1000 }}>
      <div style={{ width:"100%",maxWidth:500 }}>
        <div style={{ display:"flex",justifyContent:"center",marginBottom:22 }}>
          <LogoWordmark size={19} glow/>
        </div>
        <div role="progressbar" aria-valuemin={1} aria-valuemax={STEPS.length} aria-valuenow={step+1}
          aria-label={`Setup step ${step+1} of ${STEPS.length}`}
          style={{ display:"flex",gap:8,justifyContent:"center",marginBottom:24 }}>
          {STEPS.map((_,i) => <div key={i} style={{ width:8,height:8,borderRadius:"50%",background:i<=step?S["--acc"]:"rgba(15,23,42,0.1)",transition:"background 0.3s" }}/>)}
        </div>
        <div style={{ background:S["--bg1"],border:`1px solid ${S["--line2"]}`,borderRadius:16,padding:"32px 32px 28px",minHeight:320,display:"flex",flexDirection:"column",justifyContent:"center" }}>
          {cur.id==="welcome"
            ? <div style={{ marginBottom:18 }}><LogoMark size={52} glow/></div>
            : <div style={{ width:48,height:48,borderRadius:12,background:S["--acc2"],border:`1px solid rgba(124,111,247,0.3)`,display:"flex",alignItems:"center",justifyContent:"center",color:"#6D28D9",marginBottom:18 }}><Icon name={cur.icon} size={23}/></div>}
          <h2 style={{ fontSize:20,fontWeight:600,letterSpacing:"-0.3px",marginBottom:4 }}>{cur.title}</h2>
          <p style={{ fontSize:12,color:S["--txt3"],fontFamily:"JetBrains Mono,monospace",marginBottom:22 }}>{cur.sub}</p>
          {cur.body && <p style={{ fontSize:13,color:S["--txt2"],lineHeight:1.7,marginBottom:8 }}>{cur.body}</p>}
          {cur.bullets && (
            <div style={{ display:"flex",flexDirection:"column",gap:10 }}>
              {cur.bullets.map(b => (
                <div key={b.title} style={{ display:"flex",gap:12,padding:"11px 13px",background:S["--bg2"],borderRadius:9,border:`1px solid ${S["--line"]}` }}>
                  <span style={{ flexShrink:0,color:"#6D28D9",display:"flex",alignItems:"center" }}><Icon name={b.icon} size={18}/></span>
                  <div><div style={{ fontSize:13,fontWeight:500,marginBottom:2 }}>{b.title}</div><div style={{ fontSize:11,color:S["--txt2"],lineHeight:1.5 }}>{b.desc}</div></div>
                </div>
              ))}
            </div>
          )}
          {cur.choices && (
            <div style={{ display:"flex",flexDirection:"column",gap:7 }}>
              {cur.choices.map(c => (
                <button key={c.value} type="button" aria-pressed={cfg.scan_interval_hours===c.value} onClick={() => setCfg(s => ({ ...s, scan_interval_hours: c.value }))} style={{ background:cfg.scan_interval_hours===c.value?S["--acc2"]:"rgba(15,23,42,0.025)",border:`1px solid ${cfg.scan_interval_hours===c.value?"rgba(124,111,247,0.45)":S["--line"]}`,color:cfg.scan_interval_hours===c.value?S["--txt"]:S["--txt2"],borderRadius:8,padding:"11px 14px",cursor:"pointer",display:"flex",justifyContent:"space-between",alignItems:"center",fontFamily:"inherit",fontSize:13,fontWeight:500 }}>
                  <span>{c.label}</span>
                  <div style={{ display:"flex",alignItems:"center",gap:7 }}>
                    {c.badge && <span style={{ background:S["--acc2"],color:S["--acc"],fontSize:9,padding:"2px 7px",borderRadius:3,fontFamily:"JetBrains Mono,monospace",fontWeight:700 }}>{c.badge}</span>}
                    {cfg.scan_interval_hours===c.value && <span style={{ color:S["--acc"],fontSize:14 }}>✓</span>}
                  </div>
                </button>
              ))}
            </div>
          )}
          {cur.toggles && (
            <div style={{ display:"flex",flexDirection:"column",gap:9 }}>
              {cur.toggles.map(t => (
                <button key={t.key} type="button" role="switch" aria-checked={!!cfg[t.key]}
                  onClick={() => setCfg(s => ({ ...s, [t.key]: !s[t.key] }))}
                  style={{ width:"100%",font:"inherit",textAlign:"left",display:"flex",justifyContent:"space-between",alignItems:"center",gap:12,padding:"12px 14px",background:S["--bg2"],border:`1px solid ${S["--line"]}`,borderRadius:8,cursor:"pointer" }}>
                  <span style={{ fontSize:13,color:S["--txt2"] }}>{t.label}</span>
                  <span aria-hidden="true" style={{ width:36,height:20,borderRadius:10,background:cfg[t.key]?S["--acc"]:"rgba(15,23,42,0.1)",position:"relative",transition:"background 0.2s",flexShrink:0,display:"block" }}>
                    <span style={{ position:"absolute",top:3,left:cfg[t.key]?19:3,width:14,height:14,borderRadius:"50%",background:"white",transition:"left 0.2s",display:"block" }}/>
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
        <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",marginTop:14 }}>
          {step>0 ? <button type="button" onClick={() => setStep(s=>s-1)} style={{ background:"none",border:"none",color:S["--txt3"],cursor:"pointer",fontFamily:"inherit",fontSize:13 }}>← Back</button> : <div/>}
          <button type="button" onClick={next} style={{ background:"linear-gradient(135deg,#8b7dff,#6d5ef0)",border:"none",color:"white",padding:"11px 28px",borderRadius:9,cursor:"pointer",fontFamily:"inherit",fontWeight:600,fontSize:13,boxShadow:"0 4px 16px rgba(109,94,240,0.35)" }}>{cur.cta} →</button>
        </div>
      </div>
    </div>
  );
}
