// src/components/StaySafe.jsx — plain-English scam awareness for home users.
// Defensive education only: how to recognize tech-support scams, the "paste this
// command" trick, fake optimizers, and pressure tactics.
import { Icon } from "./Icons.jsx";

const RED = "#DC2626", AMBER = "#CA8A04", GREEN = "#16A34A", VIOLET = "#6D28D9";

// "Nobody legitimate will ever…" — the hard red lines.
const NEVER = [
  { lead:"Ask you to paste a command or script.", body:"No real website or support agent will ever tell you to open Terminal, PowerShell, or the Run box (Win+R) and paste something in. That's how attackers run malware on your PC — often disguised as a “fix” or a fake “I'm not a robot” check." },
  { lead:"Call, pop up, or email saying you're “infected” — with a number to call.", body:"Real virus warnings never include a phone number. A pop-up that says “Call Microsoft/Apple now” is always a scam. Close the page; don't call." },
  { lead:"Tell you to install a remote-access tool so they can help.", body:"AnyDesk, TeamViewer, UltraViewer, ScreenConnect and similar apps are legitimate — but only ever install one because YOU chose to. If someone who contacted you first wants screen control to “fix” or “refund” you, it's a scam." },
  { lead:"Ask for gift cards, crypto, or a wire transfer.", body:"No real company, bank, or government agency takes payment or “fines” in gift cards or cryptocurrency. This request alone means it's a scam." },
  { lead:"Ask for your password or a one-time / 2FA code.", body:"Support never needs your password, and a login code is for you alone. Anyone asking for it is trying to get into your account." },
  { lead:"Rush you or threaten you.", body:"“Act now or your account/PC/files will be lost.” Urgency, fear, and threats of arrest or fines are a scammer's main tools. Real security lets you take your time." },
];

// Downloads / app categories to treat with caution.
const WARY = [
  { title:"Remote-access tools you didn't seek out", body:"Fine for IT pros you hired — a red flag when a stranger or pop-up pushes one on you. See the first rule above." },
  { title:"“PC cleaners,” optimizers & driver updaters", body:"Mostly useless, often bundled with adware, and some are scareware (“347 errors found!”). Windows and macOS maintain themselves — you don't need these." },
  { title:"Cracked / pirated software & “keygens”", body:"One of the most common ways people get infected. If it's free but shouldn't be, assume it's a trap." },
  { title:"Fake antivirus & “you're infected” downloads", body:"Real protection is your OS's built-in security or a name you chose yourself — never something a pop-up tells you to install." },
  { title:"“Update your Flash / codec / browser” prompts", body:"On a random site, these are fake. Only update an app from the app itself or its official website." },
  { title:"Attachments & links you didn't expect", body:"A .exe, .scr, .zip, or “invoice” from an unexpected email or text is guilty until proven innocent. When unsure, don't open it." },
];

// What to do instead.
const INSTEAD = [
  "Close the pop-up — or the whole browser. Never call the number it shows.",
  "Let no one you didn't hire control your screen.",
  "If you're worried about a real threat, scan here in PatchGuard or use your OS's built-in security — not the thing that's pressuring you.",
  "When in doubt, hang up and contact the company yourself using a number from their official site or the back of your card.",
];

function SectionLabel({ icon, color, children }) {
  return (
    <div style={{ display:"flex", alignItems:"center", gap:9, marginBottom:11 }}>
      <div style={{ width:28, height:28, borderRadius:8, flexShrink:0, display:"flex", alignItems:"center", justifyContent:"center", background:`${color}14`, border:`1px solid ${color}33`, color }}><Icon name={icon} size={15}/></div>
      <span style={{ fontSize:11, fontFamily:"JetBrains Mono,monospace", color:"#64748B", letterSpacing:1.5, textTransform:"uppercase", fontWeight:600 }}>{children}</span>
    </div>
  );
}

export default function StaySafe() {
  return (
    <div style={{ animation:"pg-fadein 0.25s ease", fontFamily:"'Nunito Sans',system-ui,sans-serif", color:"#0F172A", maxWidth:780 }}>
      <div style={{ marginBottom:16 }}>
        <h2 style={{ fontSize:20, fontWeight:700, letterSpacing:"-0.4px" }}>Stay safe: spot the scam</h2>
        <p style={{ color:"#64748B", fontSize:13, marginTop:3 }}>Patching keeps attackers out. This keeps you from letting them in. The simple signs almost every scam shares.</p>
      </div>

      {/* Golden rule */}
      <div style={{ display:"flex", gap:13, padding:"15px 17px", background:`${VIOLET}0d`, border:`1px solid ${VIOLET}33`, borderRadius:12, marginBottom:24 }}>
        <div style={{ color:VIOLET, flexShrink:0, marginTop:1 }}><Icon name="shieldalert" size={22}/></div>
        <div>
          <div style={{ fontSize:14, fontWeight:700, color:"#0F172A", marginBottom:4 }}>The one rule that stops most scams</div>
          <p style={{ fontSize:13, color:"#475569", lineHeight:1.6, margin:0 }}>If <strong>someone contacted you first</strong> — a call, a pop-up, an email, a text — and wants you to install something, run a command, or pay, <strong>stop</strong>. Real companies don't reach out to fix your computer. When they reach out to you, it's almost always a scam.</p>
        </div>
      </div>

      {/* Never */}
      <div style={{ marginBottom:24 }}>
        <SectionLabel icon="xcircle" color={RED}>Nobody legitimate will ever…</SectionLabel>
        <div style={{ display:"flex", flexDirection:"column", gap:7 }}>
          {NEVER.map(item => (
            <div key={item.lead} style={{ display:"flex", gap:11, padding:"12px 15px", background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderLeft:`3px solid ${RED}`, borderRadius:10 }}>
              <div style={{ color:RED, flexShrink:0, marginTop:1 }}><Icon name="xcircle" size={17}/></div>
              <div>
                <div style={{ fontSize:13.5, fontWeight:700, color:"#0F172A", marginBottom:3 }}>{item.lead}</div>
                <p style={{ fontSize:12.5, color:"#475569", lineHeight:1.55, margin:0 }}>{item.body}</p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Be wary of */}
      <div style={{ marginBottom:24 }}>
        <SectionLabel icon="download" color={AMBER}>Downloads &amp; apps to be wary of</SectionLabel>
        <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:8 }}>
          {WARY.map(w => (
            <div key={w.title} style={{ padding:"12px 14px", background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderRadius:10 }}>
              <div style={{ display:"flex", alignItems:"flex-start", gap:8, marginBottom:5 }}>
                <span style={{ color:AMBER, flexShrink:0, marginTop:1 }}><Icon name="alert" size={14}/></span>
                <span style={{ fontSize:13, fontWeight:700, color:"#0F172A", lineHeight:1.35 }}>{w.title}</span>
              </div>
              <p style={{ fontSize:12, color:"#475569", lineHeight:1.55, margin:0 }}>{w.body}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Do this instead */}
      <div>
        <SectionLabel icon="check" color={GREEN}>If something feels off, do this</SectionLabel>
        <div style={{ background:"#FFFFFF", border:"1px solid rgba(15,23,42,0.1)", borderRadius:10, padding:"6px 15px" }}>
          {INSTEAD.map((line, i, arr) => (
            <div key={i} style={{ display:"flex", gap:11, alignItems:"center", padding:"11px 0", borderBottom:i<arr.length-1?"1px solid rgba(15,23,42,0.06)":"none" }}>
              <span style={{ color:GREEN, flexShrink:0 }}><Icon name="check" size={17}/></span>
              <span style={{ fontSize:13, color:"#475569", lineHeight:1.5 }}>{line}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
