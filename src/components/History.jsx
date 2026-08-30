import { useState, useEffect } from "react";
import { loadScanHistory } from "../hooks/useStorage.js";

const SC = { CRITICAL:"#DC2626", HIGH:"#EA580C", MEDIUM:"#CA8A04", LOW:"#0284C7", NONE:"#16A34A" };
const BC = { CRITICAL:"b-crit", HIGH:"b-high", MEDIUM:"b-med", LOW:"b-low", NONE:"b-safe" };

function riskColor(s) { return s>=70?"#DC2626":s>=45?"#EA580C":s>=20?"#CA8A04":"#16A34A"; }

// Risk-score-over-time area chart. `scans` arrives newest-first; we plot chronologically.
function TrendChart({ scans }) {
  const data = [...scans].reverse();
  const W = 600, H = 150, padL = 10, padR = 10, padT = 14, padB = 22;
  const n = data.length;
  const xs = i => padL + (n === 1 ? 0 : (i / (n - 1)) * (W - padL - padR));
  const ys = v => padT + (1 - Math.max(0, Math.min(100, v)) / 100) * (H - padT - padB);
  const pts = data.map((s, i) => [xs(i), ys(s.risk_score)]);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
  const area = `${line} L${pts[n - 1][0].toFixed(1)} ${H - padB} L${pts[0][0].toFixed(1)} ${H - padB} Z`;
  const latest = data[n - 1].risk_score;
  const lc = riskColor(latest);
  const fmt = t => new Date(t).toLocaleDateString("en-US", { month: "short", day: "numeric" });

  return (
    <div style={{ background:"#FFFFFF",border:"1px solid rgba(15,23,42,0.1)",borderRadius:10,padding:"13px 15px",marginBottom:14 }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:4 }}>
        <span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:2,textTransform:"uppercase" }}>Risk Score Trend</span>
        <span style={{ fontSize:10,fontFamily:"JetBrains Mono,monospace",color:lc }}>now {latest}</span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width:"100%",height:"auto",display:"block" }}>
        <defs>
          <linearGradient id="pg-trend" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor={lc} stopOpacity="0.3"/>
            <stop offset="1" stopColor={lc} stopOpacity="0"/>
          </linearGradient>
        </defs>
        {[0,25,50,75,100].map(g => { const y = ys(g); return (
          <g key={g}>
            <line x1={padL} y1={y} x2={W-padR} y2={y} stroke="rgba(15,23,42,0.05)" strokeWidth="1"/>
            <text x={W-padR} y={y-2} textAnchor="end" fontSize="7" fontFamily="JetBrains Mono,monospace" fill="rgba(15,23,42,0.22)">{g}</text>
          </g>); })}
        <path d={area} fill="url(#pg-trend)"/>
        <path d={line} fill="none" stroke={lc} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round"/>
        {pts.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r={i === n-1 ? 3.5 : 2.2} fill={riskColor(data[i].risk_score)} stroke="#FFFFFF" strokeWidth="1"/>)}
      </svg>
      <div style={{ display:"flex",justifyContent:"space-between",marginTop:1 }}>
        <span style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#64748B" }}>{fmt(data[0].started_at)}</span>
        <span style={{ fontSize:8,fontFamily:"JetBrains Mono,monospace",color:"#64748B" }}>{fmt(data[n-1].started_at)}</span>
      </div>
    </div>
  );
}

export default function History({ notify }) {
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [expanded, setExpanded] = useState(null);

  useEffect(() => { loadScanHistory().then(h => { setHistory(h); setLoading(false); }); }, []);

  if (loading) return <div style={{ textAlign:"center",padding:60,color:"#64748B",fontFamily:"JetBrains Mono,monospace",fontSize:12 }}>Loading history…</div>;

  const trend = history.length >= 2
    ? history[0].risk_score < history[1].risk_score ? "improving" : history[0].risk_score > history[1].risk_score ? "worsening" : "stable"
    : "stable";
  const trendCfg = { improving:{label:"↓ Improving",c:"#16A34A"}, worsening:{label:"↑ Worsening",c:"#DC2626"}, stable:{label:"→ Stable",c:"#64748B"} }[trend];

  return (
    <div style={{ animation:"fadeup 0.25s ease",fontFamily:"'Nunito Sans',system-ui,sans-serif",color:"#0F172A" }}>
      <style>{`@keyframes fadeup{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}`}</style>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:18 }}>
        <div>
          <h2 style={{ fontSize:18,fontWeight:600,letterSpacing:"-0.3px" }}>Scan History</h2>
          <p style={{ color:"#64748B",fontSize:12,marginTop:3 }}>Last {history.length} scan{history.length!==1?"s":""} · Auto-saved locally</p>
        </div>
        {history.length >= 2 && <span style={{ fontSize:10,fontFamily:"JetBrains Mono,monospace",color:trendCfg.c,background:`${trendCfg.c}18`,border:`1px solid ${trendCfg.c}33`,padding:"3px 9px",borderRadius:4 }}>{trendCfg.label}</span>}
      </div>

      {history.length >= 2 && <TrendChart scans={history}/>}

      {history.length === 0 ? (
        <div style={{ textAlign:"center",padding:"50px 20px",color:"#64748B",fontFamily:"JetBrains Mono,monospace",fontSize:12,border:"1px dashed rgba(15,23,42,0.1)",borderRadius:10 }}>
          No scan history yet. Run your first scan from the Apps tab.
        </div>
      ) : history.map((scan, i) => {
        const date = new Date(scan.started_at);
        const totalCVEs = scan.results.reduce((n,r) => n+r.cves.length, 0);
        const critCount = scan.results.reduce((n,r) => n+r.cves.filter(c=>c.severity==="CRITICAL").length, 0);
        const kev = scan.kev_exposed || 0;
        const rc = riskColor(scan.risk_score);
        const r = 18, circ = 2*Math.PI*r;
        const isExp = expanded === scan.scan_id;

        return (
          <div key={scan.scan_id} style={{ background:"rgba(15,23,42,0.025)",border:"1px solid rgba(15,23,42,0.1)",borderRadius:9,overflow:"hidden",marginBottom:6 }}>
            <button type="button" aria-expanded={isExp} onClick={() => setExpanded(isExp ? null : scan.scan_id)}
              style={{ width:"100%",font:"inherit",textAlign:"left",background:"none",border:"none",color:"inherit",padding:"12px 15px",display:"flex",alignItems:"center",gap:13,cursor:"pointer" }}>
              <svg width={44} height={44} viewBox="0 0 44 44" style={{ flexShrink:0 }}>
                <circle cx={22} cy={22} r={r} fill="none" stroke="rgba(15,23,42,0.06)" strokeWidth={5}/>
                <circle cx={22} cy={22} r={r} fill="none" stroke={rc} strokeWidth={5}
                  strokeDasharray={circ} strokeDashoffset={circ*(1-scan.risk_score/100)}
                  strokeLinecap="round" transform="rotate(-90 22 22)"/>
                <text x={22} y={26} textAnchor="middle" fill="#0F172A" fontSize={10} fontWeight={600} fontFamily="JetBrains Mono,monospace">{scan.risk_score}</text>
              </svg>
              <span style={{ flex:1,display:"block" }}>
                <span style={{ display:"flex",alignItems:"center",gap:7,marginBottom:3,flexWrap:"wrap" }}>
                  <span style={{ fontSize:13,fontWeight:500 }}>{i===0?"Latest Scan":date.toLocaleDateString("en-US",{month:"short",day:"numeric",year:"numeric"})}</span>
                  {i===0 && <span style={{ background:"rgba(124,111,247,0.12)",color:"#6D28D9",fontSize:9,padding:"1px 6px",borderRadius:3,fontFamily:"JetBrains Mono,monospace",fontWeight:700 }}>LATEST</span>}
                  {kev>0 && <span style={{ background:"rgba(220,38,38,0.1)",color:"#DC2626",fontSize:9,padding:"1px 6px",borderRadius:3,fontFamily:"JetBrains Mono,monospace",fontWeight:700 }}>KEV ×{kev}</span>}
                </span>
                <span style={{ display:"flex",gap:10,fontSize:10,fontFamily:"JetBrains Mono,monospace",color:"#64748B" }}>
                  <span>{date.toLocaleTimeString("en-US",{hour:"2-digit",minute:"2-digit"})}</span>
                  <span>{scan.results.length}/{scan.total_apps} apps</span>
                  {critCount>0 && <span style={{ color:"#DC2626" }}>{critCount} critical</span>}
                  <span>{totalCVEs} CVEs total</span>
                </span>
              </span>
              <span aria-hidden="true" style={{ color:"#64748B",fontSize:10 }}>{isExp?"▲":"▼"}</span>
            </button>

            {isExp && (
              <div style={{ borderTop:"1px solid rgba(15,23,42,0.05)",padding:"10px 15px 13px",background:"rgba(15,23,42,0.03)" }}>
                <div style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#64748B",letterSpacing:1.5,marginBottom:8,textTransform:"uppercase" }}>App Results</div>
                <div style={{ display:"flex",flexDirection:"column",gap:4,maxHeight:250,overflowY:"auto" }}>
                  {[...scan.results].sort((a,b) => Math.max(...b.cves.map(c=>c.score),0) - Math.max(...a.cves.map(c=>c.score),0)).map(r => {
                    const mx = Math.max(...r.cves.map(c=>c.score),0);
                    const sev = mx>=9?"CRITICAL":mx>=7?"HIGH":mx>=4?"MEDIUM":mx>0?"LOW":"NONE";
                    return (
                      <div key={r.app_name} style={{ display:"flex",alignItems:"center",gap:9,padding:"6px 9px",background:"rgba(15,23,42,0.025)",borderRadius:6 }}>
                        <div style={{ width:6,height:6,borderRadius:2,background:SC[sev],flexShrink:0 }}/>
                        <span style={{ flex:1,fontSize:12,color:"#475569",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>{r.app_name}</span>
                        <span style={{ fontSize:10,fontFamily:"JetBrains Mono,monospace",color:"#64748B" }}>{r.cves.length} CVEs</span>
                        {r.cves.some(c=>c.is_kev) && <span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#DC2626",fontWeight:700 }}>KEV</span>}
                        {r.patched && <span style={{ fontSize:9,fontFamily:"JetBrains Mono,monospace",color:"#16A34A",fontWeight:700 }}>✓</span>}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
