import { usePrefs } from "../lib/prefs";
import { duration } from "../lib/format";
import type { MessageKey } from "../lib/messages";
import type { RunDetail } from "../lib/types";
import type { Guide } from "../lib/guide";
import { StateWord } from "./ui";

// A trace, not a story. Every cell is an enum or a count. One row per group of checks, in the
// order the engine played them. The actors are the engine, the model and the human; today only
// the engine acts, the other two show their state so the screen is ready for them.

type Outcome = "failed" | "limit" | "held" | "skipped";
const WORD: Record<Outcome, { tone: "danger" | "warn" | "success" | "muted"; mark: "diamond" | "triangle" | "check" | "dot" }> = {
  failed: { tone: "danger", mark: "diamond" },
  limit: { tone: "warn", mark: "triangle" },
  held: { tone: "success", mark: "check" },
  skipped: { tone: "muted", mark: "dot" },
};

/** The detailed trace of one campaign: what ran, what the model and the human did, at what cost. */
export default function Trace({ run, guide }: { run: RunDetail; guide: Guide }) {
  const { t, lang } = usePrefs();
  const campaign = run.campaign;
  if (!campaign) return null;

  // One row per group, in plan order. Its outcome is the worst of its verdicts and limits.
  const order: string[] = [];
  for (const row of campaign.plan) if (!order.includes(row.group)) order.push(row.group);
  const rows = order.map((group) => {
    const plan = campaign.plan.filter((r) => r.group === group);
    const played = plan.filter((r) => r.state === "played");
    const verdicts = run.verdicts.filter((v) => v.finding === group);
    const limits = run.limits.filter((l) => l.finding === group && !l.held);
    const outcome: Outcome = verdicts.some((v) => !v.ok) ? "failed" : limits.length ? "limit" : played.length ? "held" : "skipped";
    const reason = plan.find((r) => r.state === "skipped")?.reason ?? "";
    return { group, layer: plan[0].layer, played: played.length, outcome, reason };
  });

  const found = campaign.facts.filter((f) => f.technology);
  const summary = t("trace.summary", {
    steps: 4, requests: campaign.requests, facts: campaign.facts.length,
    played: campaign.plan.filter((r) => r.state === "played").length,
  });

  return (
    <details className="mt-4 bg-lab-surface border border-lab-border rounded-md">
      <summary className="cursor-pointer px-4 py-3 text-lab-ink2 hover:text-lab-ink select-none">
        <span className="font-medium text-lab-ink">{t("trace.title")}</span>
        <span className="text-lab-muted"> · {summary}</span>
      </summary>
      <div className="px-4 pb-4">
        {/* Actors and cost */}
        <div className="flex flex-wrap gap-x-6 gap-y-1.5 text-sm mb-3">
          <span><span className="text-lab-muted">{t("trace.actor.engine")} : </span>{t("trace.engine.active")}</span>
          <span><span className="text-lab-muted">{t("trace.actor.llm")} : </span>{t(campaign.steering === "guided" ? "trace.llm.used" : "trace.llm.unused")}</span>
          <span><span className="text-lab-muted">{t("trace.actor.human")} : </span>{t(campaign.steering === "human" ? "trace.human.some" : "trace.human.none")}</span>
          <span><span className="text-lab-muted">{t("trace.cost")} : </span>{t("context.requests", { n: campaign.requests })} · {duration(run.duration, lang)}</span>
        </div>

        {/* What the engine found */}
        {found.length > 0 && (
          <div className="text-sm mb-3">
            <span className="text-lab-muted">{t("trace.found")} : </span>
            {found.map((f, i) => (
              <span key={i}>{i > 0 && ", "}<span className="text-lab-ink">{f.technology}</span>
                <span className="text-lab-muted"> ({t(f.declared ? "trace.declared" : "trace.notdeclared")})</span></span>
            ))}
          </div>
        )}

        {/* One row per group of checks, in the order played */}
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-lab-muted border-b border-lab-border">
              <th className="py-1.5 pr-3 font-normal">{t("trace.col.phase")}</th>
              <th className="py-1.5 pr-3 font-normal">{t("trace.col.action")}</th>
              <th className="py-1.5 pr-3 font-normal">{t("trace.col.count")}</th>
              <th className="py-1.5 font-normal">{t("trace.col.outcome")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.group} className="border-b border-lab-border/60">
                <td className="py-1.5 pr-3 text-lab-muted whitespace-nowrap">{guide.layer(r.layer)}</td>
                <td className="py-1.5 pr-3 text-lab-ink2">{guide.group(r.group).title}</td>
                <td className="py-1.5 pr-3 text-lab-muted whitespace-nowrap">
                  {r.outcome === "skipped" ? "" : t("trace.played", { n: r.played })}
                </td>
                <td className="py-1.5">
                  <StateWord kind={WORD[r.outcome].mark} tone={WORD[r.outcome].tone}>
                    {r.outcome === "skipped"
                      ? t("trace.outcome.skipped", { why: t(`reason.${r.reason.startsWith("needs") ? "needs" : r.reason}` as MessageKey) })
                      : t(`trace.outcome.${r.outcome}` as MessageKey)}
                  </StateWord>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
