// src/components/Logo.jsx — PatchGuard Pro brand mark
//
// A crest-style shield with a "verified" check: reads as security + up-to-date.
// Pure SVG so it stays crisp from the 16px sidebar rail to the 1024px app icon.
// The same shield path is reused to rasterize the OS icons (see scripts/make-icons).

// Shared geometry so the in-app mark and the generated icon never drift apart.
export const SHIELD_PATH =
  "M32 3.5 L54 11.2 V29 C54 43.4 45.1 53.2 32 60.5 C18.9 53.2 10 43.4 10 29 V11.2 Z";
export const CHECK_PATH = "M22.5 31.8 L29.3 38.8 L42.6 23.4";

let _uid = 0;

export function LogoMark({ size = 32, glow = false }) {
  // Unique gradient ids per instance — multiple marks can live on one page.
  const id = `pg${++_uid}`;
  return (
    <svg
      width={size} height={size} viewBox="0 0 64 64" fill="none"
      style={glow ? { filter: "drop-shadow(0 4px 10px rgba(124,111,247,0.5))" } : undefined}
      role="img" aria-label="PatchGuard Pro"
    >
      <defs>
        <linearGradient id={`${id}-fill`} x1="32" y1="3.5" x2="32" y2="60.5" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#9b8dff" />
          <stop offset="1" stopColor="#6c5ce7" />
        </linearGradient>
        <linearGradient id={`${id}-hi`} x1="14" y1="6" x2="44" y2="40" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#ffffff" stopOpacity="0.5" />
          <stop offset="0.55" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={SHIELD_PATH} fill={`url(#${id}-fill)`} />
      <path d={SHIELD_PATH} fill={`url(#${id}-hi)`} />
      <path d={SHIELD_PATH} stroke="#ffffff" strokeOpacity="0.22" strokeWidth="1" />
      <path d={CHECK_PATH} stroke="#ffffff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function LogoWordmark({ size = 18, glow = false }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: size * 0.5 }}>
      <LogoMark size={size * 1.5} glow={glow} />
      <span style={{ display: "inline-flex", alignItems: "baseline", gap: 6, fontFamily: "'Nunito Sans',system-ui,sans-serif", fontWeight: 600, fontSize: size, letterSpacing: "-0.4px", color: "#0F172A" }}>
        PatchGuard
        <span style={{ fontFamily: "JetBrains Mono,monospace", fontSize: size * 0.5, fontWeight: 700, letterSpacing: "1.5px", color: "#6D28D9", background: "rgba(124,111,247,0.15)", border: "1px solid rgba(124,111,247,0.3)", borderRadius: 4, padding: "1px 5px", alignSelf: "center" }}>PRO</span>
      </span>
    </span>
  );
}
