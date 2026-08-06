// src/components/Help.jsx — groups the education content (Glossary + Stay Safe)
// under one tab with a segmented sub-nav, so the sidebar stays tidy.
import { useState } from "react";
import Glossary from "./Glossary.jsx";
import StaySafe from "./StaySafe.jsx";
import { Icon } from "./Icons.jsx";

const SUBS = [
  { id: "glossary", label: "Glossary", icon: "book" },
  { id: "safe",     label: "Stay Safe", icon: "shieldalert" },
];

export default function Help({ initial = "glossary" }) {
  const [sub, setSub] = useState(initial);
  return (
    <div style={{ animation: "pg-fadein 0.25s ease" }}>
      <div role="tablist" aria-label="Help sections" style={{ display: "flex", gap: 7, marginBottom: 20 }}>
        {SUBS.map(s => {
          const active = sub === s.id;
          return (
            <button
              key={s.id} type="button" role="tab" aria-selected={active}
              onClick={() => setSub(s.id)}
              style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px", borderRadius: 9, border: `1px solid ${active ? "rgba(124,111,247,0.45)" : "rgba(15,23,42,0.1)"}`, background: active ? "rgba(124,111,247,0.1)" : "#FFFFFF", color: active ? "#6D28D9" : "#475569", fontFamily: "'Nunito Sans',system-ui,sans-serif", fontWeight: active ? 700 : 500, fontSize: 13, cursor: "pointer" }}
            >
              <Icon name={s.icon} size={15} />{s.label}
            </button>
          );
        })}
      </div>
      {sub === "glossary" ? <Glossary /> : <StaySafe />}
    </div>
  );
}
