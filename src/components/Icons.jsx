// src/components/Icons.jsx — line icon set (replaces unicode glyphs / emojis).
// All icons are 24×24, stroke=currentColor, so they inherit text color + size.

const P = {
  dashboard: (
    <>
      <rect x="3" y="3" width="8" height="8" rx="2" /><rect x="13" y="3" width="8" height="8" rx="2" />
      <rect x="3" y="13" width="8" height="8" rx="2" /><rect x="13" y="13" width="8" height="8" rx="2" />
    </>
  ),
  apps: (
    <>
      {[4, 10, 16].map(y => [4, 10, 16].map(x => <rect key={`${x}-${y}`} x={x} y={y} width="4" height="4" rx="1" />))}
    </>
  ),
  alert: (
    <>
      <path d="M12 4 L21.5 20 H2.5 Z" /><line x1="12" y1="10" x2="12" y2="14" />
      <circle cx="12" cy="17" r="0.6" fill="currentColor" stroke="none" />
    </>
  ),
  clock: (<><circle cx="12" cy="12" r="9" /><path d="M12 7 V12 L15.5 14" /></>),
  globe: (<><circle cx="12" cy="12" r="9" /><line x1="3" y1="12" x2="21" y2="12" /><ellipse cx="12" cy="12" rx="4" ry="9" /></>),
  gear: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
    </>
  ),
  bell: (<><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.73 21a2 2 0 0 1-3.46 0" /></>),
  check: (<><circle cx="12" cy="12" r="9" /><path d="M8 12.5 L11 15.5 L16.5 9" /></>),
  search: (<><circle cx="11" cy="11" r="7" /><line x1="16.5" y1="16.5" x2="21" y2="21" /></>),
  shield: (<><path d="M12 3 L20 6 V11 C20 16 16.5 19.5 12 21 C7.5 19.5 4 16 4 11 V6 Z" /><path d="M9 11.5 L11 13.5 L15 9" /></>),
  download: (<><path d="M12 3 V15" /><path d="M7 10.5 L12 15.5 L17 10.5" /><path d="M4 20 H20" /></>),
  database: (
    <>
      <ellipse cx="12" cy="6" rx="7" ry="3" />
      <path d="M5 6 V18 C5 19.66 8.13 21 12 21 C15.87 21 19 19.66 19 18 V6" />
      <path d="M19 12 C19 13.66 15.87 15 12 15 C8.13 15 5 13.66 5 12" />
    </>
  ),
  sparkle: (<path d="M12 2.5 L13.7 9.6 L21 12 L13.7 14.4 L12 21.5 L10.3 14.4 L3 12 L10.3 9.6 Z" fill="currentColor" stroke="none" />),
  landmark: (
    <>
      <path d="M12 3 L21 8 H3 Z" /><line x1="3" y1="21" x2="21" y2="21" /><line x1="3" y1="11" x2="21" y2="11" />
      <line x1="6" y1="11" x2="6" y2="21" /><line x1="10" y1="11" x2="10" y2="21" /><line x1="14" y1="11" x2="14" y2="21" /><line x1="18" y1="11" x2="18" y2="21" />
    </>
  ),
  book: (<><path d="M2 3.5h6a4 4 0 0 1 4 4v13a3 3 0 0 0-3-3H2z" /><path d="M22 3.5h-6a4 4 0 0 0-4 4v13a3 3 0 0 1 3-3h7z" /></>),
  info: (<><circle cx="12" cy="12" r="9" /><line x1="12" y1="11" x2="12" y2="16.5" /><circle cx="12" cy="7.6" r="0.7" fill="currentColor" stroke="none" /></>),
  shieldalert: (<><path d="M12 3 L20 6 V11 C20 16 16.5 19.5 12 21 C7.5 19.5 4 16 4 11 V6 Z" /><line x1="12" y1="8.5" x2="12" y2="13" /><circle cx="12" cy="16" r="0.6" fill="currentColor" stroke="none" /></>),
  xcircle: (<><circle cx="12" cy="12" r="9" /><line x1="9" y1="9" x2="15" y2="15" /><line x1="15" y1="9" x2="9" y2="15" /></>),
  help: (<><circle cx="12" cy="12" r="9" /><path d="M9.2 9.2a2.8 2.8 0 0 1 5.4 1c0 1.9-2.8 2.5-2.8 2.5" /><circle cx="12" cy="17" r="0.6" fill="currentColor" stroke="none" /></>),
};

// Nav-tab id → icon name.
export const NAV_ICON = { dashboard: "dashboard", apps: "apps", cves: "alert", history: "clock", intel: "globe", learn: "book", safe: "shieldalert", settings: "gear" };

export function Icon({ name, size = 20, strokeWidth = 1.8, style }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" style={style}>
      {P[name] || null}
    </svg>
  );
}
