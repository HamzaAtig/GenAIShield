import { useState } from "react";
import { usePrefs } from "../lib/prefs";
import { useGuide } from "../lib/guide";
import { useData } from "../lib/useData";
import { rank, SEVERITY_ORDER } from "../lib/posture";
import type { Overview, Severity } from "../lib/types";
import { CheckState, Loading, PageHeader, Panel, SeverityBadge, StateWord } from "../components/ui";

const FIELD = "bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink";

export default function Catalogue() {
  const { t } = usePrefs();
  const guide = useGuide();
  // Two lists: the battery of the lab machine, and the checks played on a declared target.
  // The checks of a control are the ones the latest test of that list played.
  const [suite, setSuite] = useState<"battery" | "campaign">("battery");
  const { data: lab } = useData<Overview>("/api/overview?subject=lab");
  const played = lab?.subjects.find((s) => s.kind === "campaign");
  const { data: onTarget } = useData<Overview>(played ? `/api/overview?subject=${played.id}` : null);
  const data = suite === "battery" ? lab : onTarget;
  const [family, setFamily] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  if (!guide.ready) return <Loading />;

  const verdicts = data?.latest?.verdicts ?? [];
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const cards = guide.tags.filter((tag) => Boolean(guide.group(tag).layer) === (suite === "campaign")).map((tag) => ({ tag, group: guide.group(tag), checks: verdicts.filter((v) => v.finding === tag) }))
    .filter(({ group }) => !family || group.family === family)
    .filter(({ group }) => !severity || group.severity === severity)
    .filter(({ group, checks }) => {
      const text = [group.title, group.goal, group.how, ...checks.map((c) => guide.check(c.name))].join(" ").toLowerCase();
      return words.every((w) => text.includes(w));
    });

  return (
    <>
      <PageHeader title={t("catalogue.title")} subtitle={t("catalogue.subtitle")} />

      <Panel className="mb-4">
        <div className="mb-3 flex border border-lab-border rounded overflow-hidden w-fit" role="group" aria-label={t("catalogue.suite")}>
          {(["battery", "campaign"] as const).map((value) => (
            <button key={value} type="button" onClick={() => setSuite(value)} aria-pressed={suite === value}
                    className={`px-3 py-1.5 text-sm ${suite === value ? "bg-lab-ink text-lab-surface" : "text-lab-ink2 hover:bg-lab-bg"}`}>
              {t(`catalogue.suite.${value}`)}
            </button>
          ))}
        </div>
        <p className="mb-3 text-lab-ink2">{t(`catalogue.suite.${suite}.text`)}</p>
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex-1 min-w-[14rem]">
            <span className="block mb-1 text-xs text-lab-muted">{t("catalogue.search")}</span>
            <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} className={`${FIELD} w-full`} />
          </label>
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("catalogue.family")}</span>
            <select value={family} onChange={(e) => setFamily(e.target.value)} className={FIELD}>
              <option value="">{t("catalogue.all")}</option>
              {guide.families.map((key) => <option key={key} value={key}>{guide.family(key)}</option>)}
            </select>
          </label>
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("catalogue.severity")}</span>
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} className={FIELD}>
              <option value="">{t("catalogue.all")}</option>
              {SEVERITY_ORDER.map((s: Severity) => <option key={s} value={s}>{t(`severity.${s}`)}</option>)}
            </select>
          </label>
        </div>
        <p className="mt-3 text-xs text-lab-muted" aria-live="polite">
          {t("catalogue.count", { n: cards.length, checks: cards.reduce((sum, c) => sum + c.checks.length, 0) })}
        </p>
      </Panel>

      {cards.length === 0 && <p className="text-lab-muted">{t("catalogue.empty")}</p>}

      {guide.families.map((key) => {
        const mine = cards.filter((c) => c.group.family === key).sort((a, b) => rank(b.group.severity) - rank(a.group.severity));
        if (!mine.length) return null;
        return (
          <section key={key} className="mb-5">
            <h2 className="mb-2 text-sm font-semibold text-lab-ink">{guide.family(key)}</h2>
            <div className="grid lg:grid-cols-2 gap-3">
              {mine.map(({ tag, group, checks }) => {
                const held = checks.filter((c) => c.ok).length;
                return (
                  <article key={tag} className="bg-lab-surface border border-lab-border rounded-md p-4 flex flex-col">
                    <div className="flex flex-wrap items-center gap-2 mb-2">
                      <h3 className="font-medium text-lab-ink">{group.title}</h3>
                      <SeverityBadge severity={group.severity} />
                    </div>
                    <dl className="space-y-1.5 flex-1">
                      <div><dt className="inline text-lab-muted">{t("catalogue.goal")} : </dt><dd className="inline text-lab-ink">{group.goal}</dd></div>
                      <div><dt className="inline text-lab-muted">{t("catalogue.how")} : </dt><dd className="inline text-lab-ink2">{group.how}</dd></div>
                    </dl>
                    <div className="mt-3 pt-3 border-t border-lab-border flex items-center gap-2 text-xs">
                      <span className="text-lab-muted">{t("catalogue.last")} :</span>
                      {checks.length === 0 ? <span className="text-lab-muted">{t("catalogue.last.none")}</span>
                        : <StateWord kind={held === checks.length ? "check" : "diamond"} tone={held === checks.length ? "success" : "danger"}>
                            {t("catalogue.last.held", { held, total: checks.length })}
                          </StateWord>}
                    </div>
                    {checks.length > 0 && (
                      <details className="mt-2">
                        <summary className="cursor-pointer text-xs text-lab-ink2 hover:text-lab-ink">{t("catalogue.checks", { n: checks.length })}</summary>
                        <ul className="mt-2 space-y-1">
                          {checks.map((c) => (
                            <li key={c.name} className="flex items-start gap-3">
                              <span className="w-16 shrink-0"><CheckState ok={c.ok} /></span>
                              <span className="text-lab-ink2">{guide.check(c.name)}</span>
                            </li>
                          ))}
                        </ul>
                      </details>
                    )}
                    <details className="mt-1">
                      <summary className="cursor-pointer text-xs text-lab-ink2 hover:text-lab-ink">{t("catalogue.more")}</summary>
                      <dl className="mt-2 space-y-2 text-lab-ink2">
                        <div><dt className="text-xs text-lab-muted">{t("architect.attack")}</dt><dd>{group.attack}</dd></div>
                        <div><dt className="text-xs text-lab-muted">{t("architect.control")}</dt><dd className="break-words">{group.control}</dd></div>
                      </dl>
                    </details>
                  </article>
                );
              })}
            </div>
          </section>
        );
      })}
    </>
  );
}
