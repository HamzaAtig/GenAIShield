import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { get } from "./api";
import { rank } from "./posture";
import { usePrefs } from "./prefs";
import type { GuideGroup, Guides, Lang, Limit, Severity, Verdict } from "./types";

/** The guide of the lab, read in the language of the interface. English fills what French lacks. */
export interface Guide {
  ready: boolean;
  failed: boolean;
  group: (tag: string) => GuideGroup & { goal: string; how: string; family: string; severity: Severity; read: string[];
                                         layer: string; fixBy: Record<string, string> };
  layer: (id: string) => string;
  tags: string[];
  check: (name: string) => string;
  family: (key: string) => string;
  families: string[];
  severityText: (severity: Severity) => string;
  reference: (id: string) => { title: string; url: string } | undefined;
  /** The framework entries a group answers to: ISO/IEC 27002, DORA, OWASP, MITRE. */
  frameworks: (tag: string) => { framework: string; id: string; label: string; title: string; url: string }[];
  references: { id: string; title: string; url: string; usedBy: string[] }[];
}

const Context = createContext<Guide | null>(null);

export function buildGuide(guides: Guides | null, lang: Lang, failed = false): Guide {
  const en = guides?.en;
  const local = guides ? guides[lang] : undefined;
  const group = (tag: string) => {
    const base = en?.groups[tag];
    const text = local?.groups[tag] ?? base;
    return {
      title: text?.title ?? base?.title ?? tag,
      goal: text?.goal ?? base?.goal ?? "",
      how: text?.how ?? base?.how ?? "",
      attack: text?.attack ?? base?.attack ?? "",
      control: text?.control ?? base?.control ?? "",
      fix: text?.fix ?? base?.fix ?? "",
      limits: text?.limits ?? base?.limits,
      family: base?.family ?? "platform",
      severity: (base?.severity ?? "medium") as Severity,
      read: base?.read ?? [],
      layer: base?.layer ?? "",
      fixBy: text?.fixBy ?? base?.fixBy ?? {},
    };
  };
  const tags = Object.keys(en?.groups ?? {});
  return {
    ready: Boolean(guides),
    failed,
    group,
    tags,
    check: (name) => (lang === "en" ? name : local?.checks?.[name] ?? name),
    layer: (id) => local?.layers?.[id] ?? en?.layers?.[id] ?? id,
    family: (key) => local?.families[key] ?? en?.families[key] ?? key,
    families: Object.keys(en?.families ?? {}),
    severityText: (severity) => local?.severities[severity] ?? en?.severities[severity] ?? "",
    reference: (id) => en?.references?.[id],
    frameworks: (tag) => Object.entries(en?.groups[tag]?.maps ?? {}).flatMap(([name, ids]) => {
      const framework = en?.frameworks?.[name];
      return framework ? ids.filter((id) => framework.entries[id]).map((id) => ({
        framework: framework.title, id, title: framework.entries[id].title, url: framework.entries[id].url ?? framework.url,
        label: `${framework.short ?? ""} ${framework.entries[id].label ?? id}`.trim(),
      })) : [];
    }),
    references: Object.entries(en?.references ?? {}).map(([id, ref]) => ({
      id, ...ref, usedBy: tags.filter((tag) => en?.groups[tag].read?.includes(id)).map((tag) => group(tag).title),
    })),
  };
}

export function GuideProvider({ children }: { children: ReactNode }) {
  const { lang } = usePrefs();
  const [guides, setGuides] = useState<Guides | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    get<Guides>("/api/guide").then(setGuides).catch(() => setFailed(true));
  }, []);
  const guide = useMemo(() => buildGuide(guides, lang, failed), [guides, lang, failed]);
  return <Context.Provider value={guide}>{children}</Context.Provider>;
}

export function useGuide(): Guide {
  const guide = useContext(Context);
  if (!guide) throw new Error("useGuide needs GuideProvider");
  return guide;
}

export interface FamilyRow { key: string; title: string; held: number; total: number; failed: number; limits: number; worst: Severity }

/** One row per family of attack: what held, what failed, and how bad a failure there is. */
export function byFamily(guide: Guide, verdicts: Verdict[], limits: Limit[]): FamilyRow[] {
  return guide.families.map((key) => {
    const mine = verdicts.filter((v) => guide.group(v.finding).family === key);
    const failed = mine.filter((v) => !v.ok);
    const severities = (failed.length ? failed : mine).map((v) => guide.group(v.finding).severity);
    const worst = severities.sort((a, b) => rank(b) - rank(a))[0] ?? "medium";
    return {
      key, title: guide.family(key), total: mine.length, held: mine.length - failed.length, failed: failed.length,
      limits: limits.filter((m) => !m.held && guide.group(m.finding).family === key).length, worst,
    };
  }).filter((row) => row.total > 0);
}

/** Failed checks, the most severe first. */
export function bySeverity(guide: Guide, verdicts: Verdict[]): Verdict[] {
  return verdicts.filter((v) => !v.ok)
    .sort((a, b) => rank(guide.group(b.finding).severity) - rank(guide.group(a.finding).severity));
}
