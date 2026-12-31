import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Play, Square } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { ApiError, post } from "../lib/api";
import { useGuide } from "../lib/guide";
import type { MessageKey } from "../lib/messages";
import { said, useStack } from "../lib/stack";
import { addresses, missing, useTargets } from "../lib/targets";
import { useData } from "../lib/useData";
import type { LaunchState, Preview, PreviewRow } from "../lib/types";
import { RunLog, RunProgress } from "../components/RunProgress";
import { Button, Notice, Panel, StateWord } from "../components/ui";
import { TargetState } from "./Targets";

const ERRORS = ["not_authorized", "environment", "no_address", "already_running", "not_found"];
const FIELD = "w-full bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink";

/** A campaign on a declared target: what will be played and why, then its progress. */
export default function CampaignLaunch({ run, onChanged }: { run: LaunchState["run"]; onChanged: () => Promise<unknown> }) {
  const { t, lang } = usePrefs();
  const guide = useGuide();
  const stack = useStack();
  const { targets, loaded } = useTargets();
  const ready = targets.filter((target) => missing(target).length === 0);
  const [chosen, setChosen] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mine = run.kind === "campaign";
  const running = run.state === "running";

  useEffect(() => {
    if (!chosen && ready.length) setChosen(mine && run.target ? run.target.id : ready[0].id);
  }, [chosen, ready, mine, run.target]);
  const target = ready.find((item) => item.id === chosen) ?? null;
  const { data: plan } = useData<Preview>(target ? `/api/targets/${target.id}/plan` : null);

  const start = async () => {
    if (!target) return;
    setBusy(true);
    setMessage(null);
    try {
      await post("/api/launch", { mode: "campaign", target: target.id });
    } catch (e) {
      setMessage(t(`campaign.error.${e instanceof ApiError && ERRORS.includes(e.code) ? e.code : "other"}` as MessageKey));
    }
    await onChanged();
    setBusy(false);
  };
  const stop = async () => {
    if (!window.confirm(t("campaign.stop.confirm"))) return;
    setBusy(true);
    await post("/api/launch/stop").catch(() => undefined);
    await onChanged();
    setBusy(false);
  };

  const label = (id: string) => { const tech = stack.technologies.find((item) => item.id === id); return tech ? said(tech.label, lang) : id; };
  const why = (row: PreviewRow) => row.state === "missing"
    ? t("campaign.plan.missing", { what: row.missing.map((need) => t(`need.${need}` as MessageKey)).join(", ") })
    : row.always ? t("campaign.plan.always")
    : row.selectedBy.length ? t("campaign.plan.by", { what: row.selectedBy.map(label).join(", ") })
    : t("campaign.plan.discovery");
  const written = plan?.layers.filter((layer) => layer.written).map((layer) => guide.layer(layer.id)) ?? [];
  const later = plan?.layers.filter((layer) => !layer.written)
    .map((layer) => stack.layers.find((item) => item.id === layer.id)?.title[lang] ?? layer.id) ?? [];
  const empty = target ? stack.layers.filter((layer) => !stack.technologies.some((tech) => tech.layer === layer.id && target.stack.includes(tech.id))) : [];

  return (
    <>
      <p className="mb-3 text-lab-muted max-w-3xl">{t("campaign.subtitle")}</p>
      {running && !mine && <div className="mb-3"><Notice tone="warn">{t("campaign.other")}</Notice></div>}
      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title={t("launch.what")}>
          <div className="space-y-3">
            <label className="block">
              <span className="block mb-1 text-xs text-lab-muted">{t("draft.target")}</span>
              {ready.length > 0 ? (
                <select value={chosen} onChange={(e) => setChosen(e.target.value)} disabled={running} className={FIELD}>
                  {ready.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
                </select>
              ) : <span className="text-lab-ink2">{loaded ? t("draft.target.none") : t("common.loading")}</span>}
            </label>
            {target && (
              <div className="text-lab-ink2 space-y-1">
                <div className="flex flex-wrap items-center gap-2"><TargetState target={target} />
                  <span>{t("draft.target.scope", { addresses: addresses(target).length, accounts: target.accounts.length,
                                                    partners: target.partners.filter((p) => p.allowed).length })}</span></div>
                <p>{t("campaign.context", { declared: target.stack.length, empty: empty.length })}</p>
              </div>
            )}
            <Link to="/targets" className="block text-xs underline text-lab-ink2 hover:text-lab-ink">{t("draft.target.manage")}</Link>
            {plan && (
              <div className="pt-3 border-t border-lab-border space-y-1">
                <div><span className="text-lab-muted">{t("campaign.layers.written")} : </span><span className="text-lab-ink">{written.join(", ")}</span></div>
                <div className="text-xs text-lab-muted">{t("campaign.layers.later")} : {later.join(", ")}</div>
                <div className="text-lab-ink2">{t("steer.auto")}. {t("campaign.rules", { rate: target?.maxRate || "5" })}</div>
              </div>
            )}
            {plan?.blocked && <Notice tone="danger">{t(`campaign.error.${plan.blocked}` as MessageKey)}</Notice>}
            {message && <Notice tone="danger">{message}</Notice>}
            <div className="flex items-center gap-2 pt-1">
              {running && mine
                ? <Button tone="danger" onClick={stop} disabled={busy}><Square size={14} aria-hidden="true" />{t("launch.stop")}</Button>
                : <Button tone="primary" onClick={start} disabled={busy || running || !target || Boolean(plan?.blocked)}><Play size={14} aria-hidden="true" />{t("launch.start")}</Button>}
            </div>
          </div>
        </Panel>

        {mine ? <RunProgress run={run} /> : <Panel title={t("launch.progress")}><Notice tone="muted">{t("campaign.state.idle")}</Notice></Panel>}
      </div>

      {plan && (
        <Panel title={t("campaign.plan")} hint={t("campaign.plan.hint")} className="mt-4">
          <ul className="divide-y divide-lab-border">
            {plan.checks.map((row) => {
              const group = guide.group(row.group);
              return (
                <li key={row.check} className="py-2 grid md:grid-cols-[1fr_auto] gap-x-4 gap-y-0.5">
                  <div className="min-w-0">
                    <div className="text-lab-ink">{group.title}</div>
                    <div className="text-xs text-lab-muted">{group.how}</div>
                  </div>
                  <div className="md:text-right">
                    {row.state === "ready" && <StateWord kind="check" tone="success">{t("campaign.plan.ready")}</StateWord>}
                    {row.state === "discovery" && <StateWord kind="ring" tone="muted">{t("campaign.plan.maybe")}</StateWord>}
                    {row.state === "missing" && <StateWord kind="triangle" tone="warn">{t("campaign.plan.notready")}</StateWord>}
                    <div className="text-xs text-lab-muted">{why(row)}</div>
                  </div>
                </li>
              );
            })}
          </ul>
          {plan.notes.map((note) => (
            <div key={note.code + note.about} className="mt-2"><Notice tone="warn">{t(`note.${note.code}` as MessageKey, { about: note.about })}</Notice></div>
          ))}
        </Panel>
      )}
      {mine && <RunLog run={run} />}
    </>
  );
}
