// src/components/Glossary.jsx — plain-English explanations of every term in the app.
import { Icon } from "./Icons.jsx";

const SEV = { CRITICAL:"#DC2626", HIGH:"#EA580C", MEDIUM:"#CA8A04", LOW:"#0284C7", SAFE:"#16A34A" };

const SECTIONS = [
  {
    title: "The basics",
    icon: "shield",
    terms: [
      { term:"Vulnerability", abbr:"a.k.a. a security flaw", def:"A weakness in an app that an attacker could use to break in, steal your data, or take over your device. PatchGuard finds these and tells you which apps to update." },
      { term:"Patch", abbr:"= an update", def:"A fix released by the app's maker that closes a security hole. “Patching” just means installing that update — usually the single best thing you can do to stay safe." },
      { term:"Risk Score", abbr:"0–100, lower is safer", def:"PatchGuard's overall health grade for your device. It combines how many flaws you have and how serious they are into one number, so you can see at a glance whether you're in good shape." },
    ],
  },
  {
    title: "How flaws are named & rated",
    icon: "alert",
    terms: [
      { term:"CVE", abbr:"Common Vulnerabilities and Exposures", def:"The world's shared ID system for known security flaws. Each flaw gets a unique number like CVE-2024-12345, so everyone — researchers, vendors, and tools like this one — refers to the same issue. Think of it as a case number for a specific flaw." },
      { term:"CVSS Score", abbr:"0– 10, higher is worse", def:"A standard severity rating for how dangerous a single flaw is. 9–10 means critical, under 4 means low. It's what PatchGuard uses to sort issues by how urgently they need fixing." },
    ],
  },
  {
    title: "Severity levels",
    icon: "alert",
    severity: [
      { level:"CRITICAL", range:"9.0 – 10", def:"Can let an attacker fully take over your device. Update immediately.", c:SEV.CRITICAL },
      { level:"HIGH", range:"7.0 – 8.9", def:"Serious risk of a breach. Update within a few days.", c:SEV.HIGH },
      { level:"MEDIUM", range:"4.0 – 6.9", def:"Moderate risk. Update soon, at your convenience.", c:SEV.MEDIUM },
      { level:"LOW", range:"0.1 – 3.9", def:"Minor impact. Safe to update on your normal schedule.", c:SEV.LOW },
    ],
  },
  {
    title: "Is it being used by attackers?",
    icon: "landmark",
    terms: [
      { term:"KEV", abbr:"Known Exploited Vulnerabilities", def:"A list from CISA (the U.S. cybersecurity agency) of flaws that criminals are actively using in real-world attacks right now. If one of your apps is flagged KEV, fix that one first — it's not just theoretical." },
      { term:"Actively Exploited", abbr:"the ⚠ KEV badge", def:"Shorthand for “this flaw appears on the KEV list.” These are the highest-priority items, even above a high CVSS score, because attacks are happening today." },
    ],
  },
  {
    title: "Where the data comes from",
    icon: "globe",
    terms: [
      { term:"NVD", abbr:"National Vulnerability Database", def:"The U.S. government's official catalog of known software flaws, run by NIST. PatchGuard checks your installed apps against it live — nothing is stored or guessed." },
      { term:"CISA", abbr:"Cybersecurity & Infrastructure Security Agency", def:"The U.S. agency that publishes the KEV “actively exploited” list. When PatchGuard says a flaw is being exploited, that's coming straight from CISA." },
    ],
  },
  {
    title: "Fixing your apps",
    icon: "download",
    terms: [
      { term:"winget / Homebrew", abbr:"Windows / Mac updaters", def:"Built-in, trusted “app-store” tools that download and install app updates safely. PatchGuard uses winget on Windows and Homebrew (“brew”) on Mac to update your apps with one click — you never have to hunt for download pages." },
      { term:"Patch All", abbr:"the one-click button", def:"Queues up every app that has a fix waiting and updates them one after another, showing progress as it goes. The fastest way to bring your whole device up to date." },
    ],
  },
  {
    title: "Admin & permissions",
    icon: "shieldalert",
    terms: [
      { term:"Administrator access", abbr:"a.k.a. admin rights", def:"Permission to change things that affect the whole computer, not just your own account. Updating an app everyone on the PC shares needs it. Windows and macOS gate this on purpose, so no app can make big changes without your OK." },
      { term:"UAC prompt", abbr:"Windows · User Account Control", def:"The Windows box that dims the screen and asks “Do you want to allow this app to make changes?” It's Windows checking with you before an installer runs. When you just clicked Patch, choosing Yes is expected and safe." },
      { term:"Password prompt", abbr:"macOS · the admin dialog", def:"On a Mac, the same idea: a box asking for your login password before an update touches a protected area. It's your Mac confirming that you approve." },
      { term:"“Needs admin”", abbr:"the amber shield badge", def:"PatchGuard's way of saying an update couldn't finish on its own because it changes a system-wide app and needs your permission. Nothing broke — it's just waiting for your go-ahead." },
      { term:"Retry as admin  ↗", abbr:"the amber button", def:"Runs the same update again, this time asking Windows (a UAC prompt) or your Mac (your password) to approve it. On Windows you'll see one prompt; on Mac, PatchGuard opens Terminal so you can type your password there." },
    ],
    note: "A prompt you started yourself — right after clicking Patch or Retry as admin — is normal and safe to approve. A prompt that pops up on its own, or one a phone caller or website tells you to approve, is not: see the Stay Safe tab.",
  },
  {
    title: "Getting help",
    icon: "sparkle",
    terms: [
      { term:"AI Analysis  ✦", abbr:"powered by Claude", def:"Tap the ✦ button on any app to get plain-English guidance: what the flaw means for you, how urgent it is, and exactly what to do — so you never have to read a technical security report. Your data is analyzed privately; no app details are stored." },
    ],
  },
];

function TermCard({ term, abbr, def }) {
  return (
    <div style={{ padding:"13px 15px", background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderRadius:10 }}>
      <div style={{ display:"flex", alignItems:"baseline", gap:8, flexWrap:"wrap", marginBottom:5 }}>
        <span style={{ fontSize:14, fontWeight:700, color:"#0F172A", letterSpacing:"-0.2px" }}>{term}</span>
        {abbr && <span style={{ fontSize:11, color:"#64748B", fontFamily:"JetBrains Mono,monospace" }}>{abbr}</span>}
      </div>
      <p style={{ fontSize:13, color:"#475569", lineHeight:1.6, margin:0 }}>{def}</p>
    </div>
  );
}

export default function Glossary() {
  return (
    <div style={{ animation:"pg-fadein 0.25s ease", fontFamily:"'Nunito Sans',system-ui,sans-serif", color:"#0F172A", maxWidth:760 }}>
      <div style={{ marginBottom:18 }}>
        <h2 style={{ fontSize:20, fontWeight:700, letterSpacing:"-0.4px" }}>Security terms, explained</h2>
        <p style={{ color:"#64748B", fontSize:13, marginTop:3 }}>Every bit of jargon PatchGuard uses, in plain English. No security background needed.</p>
      </div>

      <div style={{ display:"flex", flexDirection:"column", gap:22 }}>
        {SECTIONS.map(sec => (
          <div key={sec.title}>
            <div style={{ display:"flex", alignItems:"center", gap:9, marginBottom:10 }}>
              <div style={{ width:28, height:28, borderRadius:8, flexShrink:0, display:"flex", alignItems:"center", justifyContent:"center", background:"rgba(124,111,247,0.1)", border:"1px solid rgba(124,111,247,0.25)", color:"#6D28D9" }}><Icon name={sec.icon} size={15}/></div>
              <span style={{ fontSize:11, fontFamily:"JetBrains Mono,monospace", color:"#64748B", letterSpacing:1.5, textTransform:"uppercase", fontWeight:600 }}>{sec.title}</span>
            </div>

            {sec.severity ? (
              <div style={{ display:"flex", flexDirection:"column", gap:6 }}>
                {sec.severity.map(s => (
                  <div key={s.level} style={{ display:"flex", alignItems:"center", gap:13, padding:"11px 15px", background:"#FFFFFF", border:`1px solid ${s.c}33`, borderLeft:`3px solid ${s.c}`, borderRadius:10 }}>
                    <div style={{ display:"flex", alignItems:"center", gap:8, minWidth:150, flexShrink:0 }}>
                      <span style={{ background:`${s.c}1f`, color:s.c, fontSize:9, fontWeight:800, fontFamily:"JetBrains Mono,monospace", letterSpacing:0.5, padding:"2px 8px", borderRadius:4 }}>{s.level}</span>
                      <span style={{ fontSize:11, fontFamily:"JetBrains Mono,monospace", color:"#64748B" }}>{s.range}</span>
                    </div>
                    <span style={{ fontSize:13, color:"#475569", lineHeight:1.5 }}>{s.def}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:8 }}>
                {sec.terms.map(t => <TermCard key={t.term} {...t}/>)}
              </div>
            )}

            {sec.note && (
              <div style={{ display:"flex", gap:10, marginTop:8, padding:"11px 14px", background:"rgba(202,138,4,0.08)", border:"1px solid rgba(202,138,4,0.28)", borderRadius:10 }}>
                <span style={{ color:"#CA8A04", flexShrink:0, marginTop:1 }}><Icon name="shieldalert" size={16}/></span>
                <p style={{ fontSize:12.5, color:"#475569", lineHeight:1.55, margin:0 }}>{sec.note}</p>
              </div>
            )}
          </div>
        ))}
      </div>

      <div style={{ marginTop:22, padding:"13px 16px", background:"rgba(124,111,247,0.06)", border:"1px solid rgba(124,111,247,0.2)", borderRadius:10, fontSize:12.5, color:"#475569", lineHeight:1.6 }}>
        <strong style={{ color:"#0F172A" }}>Still unsure about something?</strong> Open any app in the Applications tab and tap the <span style={{ color:"#6D28D9", fontWeight:700 }}>&#10022; AI</span> button for a plain-English explanation written for your exact situation.
      </div>
    </div>
  );
}
