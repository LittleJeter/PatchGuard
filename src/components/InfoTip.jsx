// src/components/InfoTip.jsx — inline ⓘ that explains a jargon term in context.
// Hover/focus shows a short plain-English definition; click jumps to the Learn tab.
// The tooltip renders in a portal so it's never clipped by overflow/transform ancestors.
import { useState, useRef } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icons.jsx";

// Short definitions — the one-liner versions of the Learn tab entries.
export const TERMS = {
  RISK: { title:"Risk score", short:"Your device's overall safety grade, 0–100. Lower is safer — it blends how many issues you have with how serious they are." },
  CVE:  { title:"CVE", short:"A known security flaw with a unique ID (e.g. CVE-2024-12345) — a shared “case number” so everyone means the same issue." },
  CVSS: { title:"CVSS score", short:"A 0–10 rating of how dangerous a flaw is. 9–10 is critical, under 4 is low. Used to sort issues by urgency." },
  KEV:  { title:"KEV", short:"CISA's “Known Exploited Vulnerabilities” list — flaws attackers are using in real attacks right now. Fix these first." },
  NVD:  { title:"NVD", short:"The U.S. government's official database of known software flaws (run by NIST). PatchGuard checks your apps against it live." },
};

export function InfoTip({ term, size = 13, onLearnMore }) {
  const t = TERMS[term];
  const [pos, setPos] = useState(null);
  const ref = useRef(null);
  if (!t) return null;

  const show = () => {
    const r = ref.current?.getBoundingClientRect();
    if (!r) return;
    const left = Math.min(Math.max(r.left + r.width / 2, 140), (typeof window !== "undefined" ? window.innerWidth : 800) - 140);
    setPos({ left, top: r.bottom + 8 });
  };
  const hide = () => setPos(null);

  return (
    <>
      <button
        ref={ref} type="button"
        aria-label={`What is ${t.title}?`}
        onMouseEnter={show} onMouseLeave={hide} onFocus={show} onBlur={hide}
        onClick={() => onLearnMore && onLearnMore()}
        style={{ display:"inline-flex", alignItems:"center", justifyContent:"center", padding:0, margin:0, border:"none", background:"none", color:"#94A3B8", cursor:"pointer", verticalAlign:"middle", lineHeight:0 }}
        onMouseOver={e => (e.currentTarget.style.color = "#6D28D9")}
        onMouseOut={e => (e.currentTarget.style.color = "#94A3B8")}
      >
        <Icon name="info" size={size} strokeWidth={2} />
      </button>
      {pos && createPortal(
        <div role="tooltip" style={{ position:"fixed", left:pos.left, top:pos.top, transform:"translateX(-50%)", zIndex:2000, width:250, maxWidth:"88vw", background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.12)", borderRadius:10, boxShadow:"0 10px 30px rgba(15,23,42,0.16)", padding:"11px 13px", pointerEvents:"none", animation:"pg-fadein 0.12s ease" }}>
          <div style={{ fontSize:12.5, fontWeight:700, color:"#0F172A", fontFamily:"'Nunito Sans',system-ui,sans-serif", marginBottom:4 }}>{t.title}</div>
          <p style={{ fontSize:12, color:"#475569", lineHeight:1.55, margin:0, fontFamily:"'Nunito Sans',system-ui,sans-serif" }}>{t.short}</p>
          {onLearnMore && <div style={{ fontSize:11, color:"#6D28D9", fontWeight:700, marginTop:7, fontFamily:"'Nunito Sans',system-ui,sans-serif" }}>Tap for the full glossary →</div>}
        </div>,
        document.body
      )}
    </>
  );
}
