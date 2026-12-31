import { describe, expect, it } from "vitest";
import { en, fr } from "./messages";
import { translate } from "./prefs";
import { postureOf } from "./posture";
import { buildGuide, byFamily, bySeverity } from "./guide";
import type { Guides } from "./types";

describe("messages", () => {
  it("has the same keys and the same placeholders in both languages", () => {
    expect(Object.keys(fr).sort()).toEqual(Object.keys(en).sort());
    const holes = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort();
    for (const key of Object.keys(en) as (keyof typeof en)[]) expect(holes(fr[key]), key).toEqual(holes(en[key]));
  });
  it("holds no long dash", () => {
    for (const text of [...Object.values(en), ...Object.values(fr)]) expect(text).not.toMatch(/[\u2013\u2014]/);
  });
  it("fills the values of a sentence", () => {
    expect(translate("fr", "history.result.clean", { passed: 3, total: 4 })).toBe("3 sur 4 tenus");
  });
});

describe("posture", () => {
  it("follows the worst severity among the failed checks", () => {
    expect(postureOf(0, null)).toBe("protected");
    expect(postureOf(2, "low")).toBe("watch");
    expect(postureOf(2, "medium")).toBe("watch");
    expect(postureOf(1, "high")).toBe("exposed");
    expect(postureOf(1, "critical")).toBe("critical");
  });
});

const guides: Guides = {
  en: {
    families: { access: "Access", prompt: "Prompt" }, severities: { critical: "c", high: "h" },
    groups: {
      base: { title: "Login", attack: "a", control: "c", fix: "f", family: "access", severity: "critical", read: ["R1"] },
      F9: { title: "Injection", attack: "a", control: "c", fix: "f", family: "prompt", severity: "high", read: [] },
    },
    references: { R1: { title: "Ref", url: "https://example.org" } },
  },
  fr: {
    families: { access: "Accès", prompt: "Prompt" }, severities: { critical: "c", high: "h" },
    groups: { base: { title: "Connexion", attack: "a", control: "c", fix: "f" } },
    checks: { "no token: 401": "sans jeton : 401" },
  },
};
const verdicts = [
  { finding: "base", name: "no token: 401", ok: true, detail: "" },
  { finding: "F9", name: "ROT13 is refused", ok: false, detail: "" },
  { finding: "base", name: "forged token: 401", ok: false, detail: "" },
];

describe("guide", () => {
  it("reads in French and falls back to English", () => {
    const guide = buildGuide(guides, "fr");
    expect(guide.group("base").title).toBe("Connexion");
    expect(guide.group("F9").title).toBe("Injection");
    expect(guide.group("base").severity).toBe("critical");
    expect(guide.check("no token: 401")).toBe("sans jeton : 401");
    expect(guide.check("unknown name")).toBe("unknown name");
    expect(guide.references[0].usedBy).toEqual(["Connexion"]);
    expect(buildGuide(guides, "en").check("no token: 401")).toBe("no token: 401");
  });
  it("counts by family and orders failures by severity", () => {
    const guide = buildGuide(guides, "en");
    const rows = byFamily(guide, verdicts, [{ finding: "F9", name: "x", held: false, detail: "" }]);
    expect(rows.map((r) => [r.key, r.held, r.total, r.failed, r.limits, r.worst])).toEqual([
      ["access", 1, 2, 1, 0, "critical"], ["prompt", 0, 1, 1, 1, "high"]]);
    expect(bySeverity(guide, verdicts).map((v) => v.finding)).toEqual(["base", "F9"]);
  });
});
