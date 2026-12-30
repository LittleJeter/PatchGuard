// src/lib/cveMatch.js — version- and product-aware CVE matching.
//
// Security-critical: this decides whether an installed app is reported as
// vulnerable. Getting it wrong in one direction cries wolf (users mute the
// tool); in the other it hides a real exposure. Extracted from App.jsx so it
// can be unit-tested in isolation — see cveMatch.test.js.

// ─── VERSION-AWARE MATCHING ──────────────────────────────────────────────────
// Compare dotted version strings numerically ("23.006.20320" -> [23,6,20320]).
export function cmpVer(a, b) {
  const pa = String(a).split(/[.\-+~_]/), pb = String(b).split(/[.\-+~_]/);
  for (let i=0; i<Math.max(pa.length, pb.length); i++) {
    const x=pa[i]??"0", y=pb[i]??"0";
    const nx=/^\d+$/.test(x), ny=/^\d+$/.test(y);
    if (nx && ny) { const d=parseInt(x,10)-parseInt(y,10); if (d) return d<0?-1:1; }
    else if (x!==y) return x<y?-1:1;
  }
  return 0;
}
// Does installed version `v` fall inside the range bounds on a cpeMatch entry?
export function inRange(v, m) {
  if (m.versionStartIncluding && cmpVer(v, m.versionStartIncluding) <  0) return false;
  if (m.versionStartExcluding && cmpVer(v, m.versionStartExcluding) <= 0) return false;
  if (m.versionEndIncluding   && cmpVer(v, m.versionEndIncluding)   >  0) return false;
  if (m.versionEndExcluding   && cmpVer(v, m.versionEndExcluding)   >= 0) return false;
  return true;
}
// Flatten every cpeMatch across a CVE's configurations.
export function cpeMatches(cve) {
  const out=[]; const walk=n=>{ if(!n) return; (n.cpeMatch||[]).forEach(m=>out.push(m)); (n.children||[]).forEach(walk); };
  (cve.configurations||[]).forEach(cfg => (cfg.nodes||[]).forEach(walk));
  return out;
}
// Maps an installed app to the CPE vendor/product tokens that identify it.
// `app`: tokens that must all appear in the DisplayName. `cpe`: token groups —
// a CVE's cpeMatch belongs to this app if any group's tokens all appear in that
// match's vendor+product. Lets us discard cross-product keyword-search noise
// (e.g. an Adobe CVE that merely name-drops "Chrome").
export const CPE_MAP = [
  { app:["google","chrome"],         cpe:[["chrome"]] },
  { app:["chrome"],                  cpe:[["chrome"]] },
  { app:["firefox"],                 cpe:[["firefox"]] },
  { app:["thunderbird"],             cpe:[["thunderbird"]] },
  { app:["edge"],                    cpe:[["edge"]] },
  { app:["acrobat"],                 cpe:[["acrobat"]] },
  { app:["zoom"],                    cpe:[["zoom"]] },
  { app:["vlc"],                     cpe:[["vlc"]] },
  { app:["7","zip"],                 cpe:[["7","zip"]] },
  { app:["7zip"],                    cpe:[["7","zip"]] },
  { app:["notepad"],                 cpe:[["notepad"]] },
  { app:["git"],                     cpe:[["git"]] },
  { app:["python"],                  cpe:[["python"]] },
  { app:["node","js"],               cpe:[["node"]] },
  { app:["nodejs"],                  cpe:[["node"]] },
  { app:["visual","studio","code"],  cpe:[["visual","studio","code"]] },
  { app:["powertoys"],               cpe:[["powertoys"]] },
  { app:["powershell"],              cpe:[["powershell"]] },
  { app:["discord"],                 cpe:[["discord"]] },
  { app:["slack"],                   cpe:[["slack"]] },
  { app:["spotify"],                 cpe:[["spotify"]] },
  { app:["steam"],                   cpe:[["steam"]] },
  { app:["obs"],                     cpe:[["obs"]] },
  { app:["audacity"],                cpe:[["audacity"]] },
  { app:["handbrake"],               cpe:[["handbrake"]] },
  { app:["telegram"],                cpe:[["telegram"]] },
  { app:["signal"],                  cpe:[["signal"]] },
  { app:["teamviewer"],              cpe:[["teamviewer"]] },
  { app:["anydesk"],                 cpe:[["anydesk"]] },
  { app:["qbittorrent"],             cpe:[["qbittorrent"]] },
  { app:["filezilla"],               cpe:[["filezilla"]] },
  { app:["wireshark"],               cpe:[["wireshark"]] },
  { app:["blender"],                 cpe:[["blender"]] },
  { app:["gimp"],                    cpe:[["gimp"]] },
  { app:["inkscape"],                cpe:[["inkscape"]] },
  { app:["libreoffice"],             cpe:[["libreoffice"]] },
  { app:["putty"],                   cpe:[["putty"]] },
  { app:["winscp"],                  cpe:[["winscp"]] },
  { app:["bitwarden"],               cpe:[["bitwarden"]] },
  { app:["keepass"],                 cpe:[["keepass"]] },
  { app:["winrar"],                  cpe:[["winrar"]] },
  { app:["dropbox"],                 cpe:[["dropbox"]] },
  { app:["obsidian"],                cpe:[["obsidian"]] },
];
// Split a name/CPE field into lowercase alphanumeric tokens.
export function nameTokens(s) { return (String(s).toLowerCase().match(/[a-z0-9]+/g)) || []; }
// Resolve an app to its CPE token-groups, preferring the most specific entry; null = unmapped.
export function appCpeGroups(appName) {
  const toks = new Set(nameTokens(appName));
  let best = null;
  for (const e of CPE_MAP) if (e.app.every(t => toks.has(t)) && (!best || e.app.length > best.app.length)) best = e;
  return best ? best.cpe : null;
}
// Vendor+product token set for one cpeMatch entry.
export function cpeMatchTokens(m) {
  const p = (m.criteria || "").split(":");
  return new Set([...nameTokens(p[3] || ""), ...nameTokens(p[4] || "")]);
}
// Disambiguates short single-token app identifiers whose token appears inside
// unrelated NVD CPE product names (e.g. "zoom" matching "inmatrix:zoom_player",
// "zoom:zoom_x3_adsl_modem", and "zoom_media_gallery", or "python" matching an
// OS CVE whose configuration happens to carry an auxiliary python tool).
export const CPE_PRODUCT_ALLOWLIST = {
  zoom:   new Set(["zoom", "meetings", "workplace", "zoom_workplace", "zoom_client_for_meetings", "rooms"]),
  python: new Set(["python"]),
  winrar: new Set(["winrar"]),
  git:    new Set(["git", "git_for_windows"]),
};
// Does this cpeMatch belong to the app described by `groups`? (null groups → accept all.)
export function cpeMatchIsForApp(m, groups) {
  if (!groups) return true;
  const p = (m.criteria || "").split(":");
  const product = (p[4] || "").toLowerCase();
  const tk = cpeMatchTokens(m);
  return groups.some(g => {
    if (!g.every(t => tk.has(t))) return false;
    if (g.length === 1 && CPE_PRODUCT_ALLOWLIST[g[0]]) {
      return CPE_PRODUCT_ALLOWLIST[g[0]].has(product);
    }
    return true;
  });
}

// "affected" | "not-affected" | "unknown" for installed version `v` vs a CVE.
// `groups` (from appCpeGroups) restricts evaluation to the app's own CPE product.
export function versionStatus(v, cve, groups) {
  if (!v || /unknown/i.test(v)) return "unknown";
  let matches = cpeMatches(cve).filter(m => m.vulnerable);
  if (!matches.length) return "unknown";
  if (groups) {
    const mine = matches.filter(m => cpeMatchIsForApp(m, groups));
    if (!mine.length) return "not-affected"; // no CPE for this product → cross-product noise
    matches = mine;
  }
  let sawConstraint=false, sawAllVersions=false;
  for (const m of matches) {
    const cpeVer=(m.criteria||"").split(":")[5];
    const pinned = cpeVer && cpeVer!=="*" && cpeVer!=="-";
    const ranged = m.versionStartIncluding||m.versionStartExcluding||m.versionEndIncluding||m.versionEndExcluding;
    if (pinned)      { sawConstraint=true; if (cmpVer(v,cpeVer)===0) return "affected"; }
    else if (ranged) { sawConstraint=true; if (inRange(v,m))         return "affected"; }
    else             sawAllVersions=true; // version "*" with no bounds → can't confirm OR exclude
  }
  if (sawAllVersions) return "unknown";              // unbounded match — keep, but don't claim certainty
  return sawConstraint ? "not-affected" : "unknown"; // bounded ranges all excluded v → safe to hide
}
