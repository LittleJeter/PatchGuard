// Tests for the version- and product-aware CVE matching logic.
//
// This module decides whether an installed app is reported as vulnerable, so
// both failure directions are covered explicitly:
//   • false positive — a patched app still reported vulnerable (users mute the tool)
//   • false negative — a real exposure hidden (the dangerous one)
import { describe, it, expect } from "vitest";
import { cmpVer, inRange, cpeMatches, appCpeGroups, cpeMatchIsForApp, versionStatus, CPE_MAP } from "./cveMatch.js";

// ── helpers to build NVD-shaped CVE payloads ─────────────────────────────────
const cm = (vendor, product, extra = {}) => ({
  vulnerable: true,
  criteria: `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`,
  ...extra,
});
const pinned = (vendor, product, ver) => ({
  vulnerable: true,
  criteria: `cpe:2.3:a:${vendor}:${product}:${ver}:*:*:*:*:*:*:*`,
});
const cve = (...matches) => ({ configurations: [{ nodes: [{ cpeMatch: matches }] }] });
const nested = (...matches) => ({ configurations: [{ nodes: [{ children: [{ cpeMatch: matches }] }] }] });

describe("cmpVer — numeric dotted-version comparison", () => {
  it("orders by numeric segment, not lexically", () => {
    expect(cmpVer("120.0.6099.109", "100.0.0.0")).toBeGreaterThan(0);
    expect(cmpVer("9.0", "10.0")).toBeLessThan(0);            // lexical would say 9 > 10
    expect(cmpVer("3.0.18", "3.0.18")).toBe(0);
  });
  it("ignores leading zeros in a segment", () => {
    expect(cmpVer("23.006.20320", "23.6.20320")).toBe(0);      // Adobe-style versions
  });
  it("treats missing trailing segments as zero", () => {
    expect(cmpVer("8.5", "8.5.4")).toBeLessThan(0);
    expect(cmpVer("8.5.0", "8.5")).toBe(0);
  });
  it("handles non-numeric separators and suffixes", () => {
    expect(cmpVer("1.2.3-beta", "1.2.3-beta")).toBe(0);
    expect(cmpVer("1.2.3", "1.2.4")).toBeLessThan(0);
  });
});

describe("inRange — CPE range bounds", () => {
  it("respects inclusive and exclusive end bounds", () => {
    expect(inRange("121.0", { versionEndExcluding: "121.0" })).toBe(false);
    expect(inRange("121.0", { versionEndIncluding: "121.0" })).toBe(true);
  });
  it("respects inclusive and exclusive start bounds", () => {
    expect(inRange("120.0", { versionStartIncluding: "120.0" })).toBe(true);
    expect(inRange("120.0", { versionStartExcluding: "120.0" })).toBe(false);
  });
  it("handles a two-sided window", () => {
    const w = { versionStartIncluding: "120.0", versionEndExcluding: "121.0" };
    expect(inRange("120.5", w)).toBe(true);
    expect(inRange("119.9", w)).toBe(false);
    expect(inRange("121.0", w)).toBe(false);
  });
});

describe("versionStatus — false positives (the cry-wolf direction)", () => {
  it("hides a CVE the installed version is already patched against", () => {
    const c = cve(cm("google", "chrome", { versionEndExcluding: "100.0" }));
    expect(versionStatus("120.0.6099.109", c, appCpeGroups("Google Chrome"))).toBe("not-affected");
  });
  it("hides a CVE pinned to a different exact version", () => {
    const c = cve(pinned("google", "chrome", "119.0.0.0"));
    expect(versionStatus("120.0.1", c, appCpeGroups("Google Chrome"))).toBe("not-affected");
  });
  it("hides a CVE that belongs to a different product entirely", () => {
    // Keyword search for "Chrome" also returns Adobe CVEs that merely mention it.
    const c = cve(cm("adobe", "acrobat_reader", { versionEndExcluding: "8.0" }));
    expect(versionStatus("120.0.6099.109", c, appCpeGroups("Google Chrome"))).toBe("not-affected");
  });
  it("does not confuse products that share a token prefix", () => {
    const git = appCpeGroups("Git");
    expect(cpeMatchIsForApp(cm("git", "git"), git)).toBe(true);
    expect(cpeMatchIsForApp(cm("gitlab", "gitlab"), git)).toBe(false);
    expect(cpeMatchIsForApp(cm("adobe", "digital_editions"), git)).toBe(false); // 'digital' contains 'git'
  });
});

describe("versionStatus — false negatives (the dangerous direction)", () => {
  it("reports a CVE whose range covers the installed version", () => {
    const c = cve(cm("google", "chrome", { versionStartIncluding: "120.0", versionEndExcluding: "121.0" }));
    expect(versionStatus("120.5", c, appCpeGroups("Google Chrome"))).toBe("affected");
  });
  it("reports a CVE pinned to exactly the installed version", () => {
    const c = cve(pinned("google", "chrome", "119.0.0.0"));
    expect(versionStatus("119.0.0.0", c, appCpeGroups("Google Chrome"))).toBe("affected");
  });
  it("still finds the app's own match when other products are listed alongside", () => {
    const c = cve(
      cm("adobe", "acrobat_reader", { versionEndExcluding: "8.0" }),           // excluded
      cm("google", "chrome", { versionStartIncluding: "120.0", versionEndExcluding: "121.0" }) // hits
    );
    expect(versionStatus("120.5", c, appCpeGroups("Google Chrome"))).toBe("affected");
  });
  it("finds matches nested inside child configuration nodes", () => {
    const c = nested(cm("google", "chrome", { versionEndExcluding: "999" }));
    expect(cpeMatches(c)).toHaveLength(1);
    expect(versionStatus("120.0", c, appCpeGroups("Google Chrome"))).toBe("affected");
  });
  it("never hides a CVE just because NVD omitted version data", () => {
    const c = cve(cm("google", "chrome"));                    // all-versions, unbounded
    expect(versionStatus("120.0", c, appCpeGroups("Google Chrome"))).toBe("unknown");
  });
});

describe("versionStatus — calibrated uncertainty", () => {
  it("reports 'unknown' rather than guessing when the install version is unusable", () => {
    const c = cve(cm("google", "chrome", { versionEndExcluding: "100" }));
    expect(versionStatus("Unknown", c, appCpeGroups("Google Chrome"))).toBe("unknown");
    expect(versionStatus("", c, appCpeGroups("Google Chrome"))).toBe("unknown");
  });
  it("reports 'unknown' when the CVE carries no CPE data at all", () => {
    expect(versionStatus("1.0", {}, null)).toBe("unknown");
    expect(versionStatus("1.0", { configurations: [] }, null)).toBe("unknown");
  });
  it("ignores cpeMatch entries flagged non-vulnerable", () => {
    const c = cve({ vulnerable: false, criteria: "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*", versionEndExcluding: "100" });
    expect(versionStatus("50.0", c, null)).toBe("unknown");
  });
  it("an unbounded match wins over a bounded miss (no false clearing)", () => {
    const c = cve(
      cm("google", "chrome", { versionEndExcluding: "100" }), // excludes v120
      cm("google", "chrome")                                  // but all-versions entry present
    );
    expect(versionStatus("120.0", c, appCpeGroups("Google Chrome"))).toBe("unknown");
  });
});

describe("appCpeGroups — app → CPE product resolution", () => {
  it("resolves known apps, preferring the most specific rule", () => {
    expect(appCpeGroups("Google Chrome")).toEqual([["chrome"]]);
    expect(appCpeGroups("Adobe Acrobat Reader DC")).toEqual([["acrobat"]]);
    expect(appCpeGroups("7-Zip 22.01 (x64)")).toEqual([["7", "zip"]]);
  });
  it("returns null for unmapped apps so they fall back to all-CPE evaluation", () => {
    expect(appCpeGroups("Some Unknown Vendor Tool")).toBeNull();
  });
  it("unmapped apps still get correct version filtering", () => {
    const c = cve(cm("randomvendor", "randomtool", { versionEndExcluding: "6.0" }));
    expect(versionStatus("5.0", c, null)).toBe("affected");
    expect(versionStatus("9.0", c, null)).toBe("not-affected");
  });
  it("every CPE_MAP entry is well-formed", () => {
    for (const e of CPE_MAP) {
      expect(Array.isArray(e.app)).toBe(true);
      expect(e.app.length).toBeGreaterThan(0);
      expect(Array.isArray(e.cpe)).toBe(true);
      expect(e.cpe.every(g => Array.isArray(g) && g.length > 0)).toBe(true);
      // tokens must be lowercase alphanumeric or they can never match
      expect(e.app.every(t => /^[a-z0-9]+$/.test(t))).toBe(true);
    }
  });
});

describe("regression — the real-world case that motivated this logic", () => {
  it("a fully patched Chrome reports clean against an old Chrome CVE", () => {
    // CVE-2009-style: affects Chrome before 2.0. A 2024 Chrome must not be flagged.
    const old = cve(cm("google", "chrome", { versionEndExcluding: "2.0.172.43" }));
    expect(versionStatus("120.0.6099.109", old, appCpeGroups("Google Chrome"))).toBe("not-affected");
  });
  it("an out-of-date Chrome is still correctly flagged", () => {
    const c = cve(cm("google", "chrome", { versionEndExcluding: "120.0" }));
    expect(versionStatus("119.0.1", c, appCpeGroups("Google Chrome"))).toBe("affected");
  });
});
