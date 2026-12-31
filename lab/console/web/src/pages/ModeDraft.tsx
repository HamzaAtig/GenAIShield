import { useState } from "react";
import { Link } from "react-router-dom";
import { Play } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { useGuide } from "../lib/guide";
import type { MessageKey } from "../lib/messages";
import type { Mode } from "../lib/modes";
import { addresses, missing, useTargets } from "../lib/targets";
import StackPreview from "../components/StackPreview";
import { Button, Mark, Notice, Panel } from "../components/ui";

const DEPTHS = ["quick", "standard", "deep"] as const;

function Segments<T extends string>({ value, options, onChange, label }: {
  value: T; options: { value: T; label: string }[]; onChange: (value: T) => void; label: string;
}) {
  return (
    <div className="flex border border-lab-border rounded overflow-hidden w-fit" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.value} type="button" onClick={() => onChange(option.value)} aria-pressed={value === option.value}
                className={`px-3 py-1.5 text-sm ${value === option.value ? "bg-lab-ink text-lab-surface" : "text-lab-ink2 hover:bg-lab-bg"}`}>
          {option.label}
        </button>
      ))}
    </div>
  );
}

/** A mode that is not wired yet: what the person would set, and what a stop with a human would look like. */
export default function ModeDraft({ mode }: { mode: Mode }) {
  const { t } = usePrefs();
  const guide = useGuide();
  const [families, setFamilies] = useState<string[]>(["prompt", "data"]);
  const [depth, setDepth] = useState<(typeof DEPTHS)[number]>("standard");
  const [steering, setSteering] = useState<"auto" | "hitl">("hitl");
  const [next, setNext] = useState<string[]>(["draft.next1", "draft.next2"]);
  const ready = useTargets().targets.filter((target) => missing(target).length === 0);
  const [targetId, setTargetId] = useState("");
  const target = ready.find((item) => item.id === targetId) ?? ready[0];
  const text = (part: string) => t(`mode.${mode.id}.${part}` as MessageKey);
  const toggle = (list: string[], set: (v: string[]) => void, key: string) =>
    set(list.includes(key) ? list.filter((k) => k !== key) : [...list, key]);

  return (
    <div className="space-y-4">
      <Notice tone="human">{t("mock.notice")}</Notice>

      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title={text("title")}>
          <div className="space-y-4">
            <div>
              <div className="mb-1.5 font-medium text-lab-ink">{t("draft.target")}</div>
              {target ? (
                <>
                  <select value={target.id} onChange={(e) => setTargetId(e.target.value)} aria-label={t("draft.target")}
                          className="w-full bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink">
                    {ready.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
                  </select>
                  <p className="mt-1.5 text-lab-ink2">
                    {t("draft.target.scope", { addresses: addresses(target).length, accounts: target.accounts.length,
                                               partners: target.partners.filter((p) => p.allowed).length })}
                  </p>
                </>
              ) : <p className="text-lab-ink2">{t("draft.target.none")}</p>}
              <Link to="/targets" className="text-xs underline text-lab-ink2 hover:text-lab-ink">{t("draft.target.manage")}</Link>
            </div>
            {mode.scope && (
              <fieldset>
                <legend className="font-medium text-lab-ink">{t("draft.scope")}</legend>
                <p className="mb-1.5 text-xs text-lab-muted">{t("draft.scope.hint")}</p>
                <div className="grid sm:grid-cols-2 gap-x-4 gap-y-1">
                  {guide.families.map((key) => (
                    <label key={key} className="flex items-center gap-2 cursor-pointer">
                      <input type="checkbox" checked={families.includes(key)} onChange={() => toggle(families, setFamilies, key)} />
                      <span className="text-lab-ink2">{guide.family(key)}</span>
                    </label>
                  ))}
                </div>
              </fieldset>
            )}
            {mode.depth && (
              <div>
                <div className="mb-1.5 font-medium text-lab-ink">{t("draft.depth")}</div>
                <Segments label={t("draft.depth")} value={depth} onChange={setDepth}
                          options={DEPTHS.map((d) => ({ value: d, label: t(`draft.depth.${d}`) }))} />
                <p className="mt-1.5 text-lab-ink2">{t(`draft.depth.${depth}.text`)}</p>
              </div>
            )}
            <div>
              <div className="mb-1.5 font-medium text-lab-ink">{t("draft.steering")}</div>
              {mode.steering === "both" ? (
                <>
                  <Segments label={t("draft.steering")} value={steering} onChange={setSteering}
                            options={[{ value: "auto", label: t("steer.auto") }, { value: "hitl", label: t("steer.hitl") }]} />
                  <p className="mt-1.5 text-lab-ink2">{t(`steer.${steering}.text`)}</p>
                </>
              ) : <p className="text-lab-ink2">{t("steer.none")}</p>}
            </div>
            <Button tone="primary" disabled><Play size={14} aria-hidden="true" />{t("launch.start")}</Button>
          </div>
        </Panel>

        <Panel title={t("draft.summary")}>
          <dl className="space-y-2">
            {(["goal", "what", "how", "needs", "duration"] as const).map((part) => (
              <div key={part} className="grid grid-cols-[7rem_1fr] gap-x-3">
                <dt className="text-xs text-lab-muted pt-0.5">{t(`modes.${part}`)}</dt>
                <dd className="text-lab-ink2">{text(part)}</dd>
              </div>
            ))}
            <div className="grid grid-cols-[7rem_1fr] gap-x-3">
              <dt className="text-xs text-lab-muted pt-0.5">{t("modes.report")}</dt>
              <dd className="text-lab-ink2">
                <ul className="list-disc ml-4 space-y-0.5">{["report1", "report2", "report3"].map((part) => <li key={part}>{text(part)}</li>)}</ul>
              </dd>
            </div>
          </dl>
        </Panel>
      </div>

      {target && mode.id !== "config" && (
        <Panel title={t("draft.context")} hint={t("targets.stack.mock")}><StackPreview chosen={target.stack} /></Panel>
      )}

      {mode.steering === "both" && steering === "hitl" && (
        <Panel title={t("draft.checkpoint")}>
          <div className="grid lg:grid-cols-2 gap-4">
            <div>
              <div className="mb-1.5 text-xs text-lab-muted">{t("draft.checkpoint.found")}</div>
              <ul className="space-y-1.5">
                {(["draft.found1", "draft.found2", "draft.found3"] as const).map((key) => (
                  <li key={key} className="flex items-start gap-2">
                    <span className="mt-1"><Mark kind="square" tone="human" /></span><span className="text-lab-ink">{t(key)}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div className="mb-1.5 text-xs text-lab-muted">{t("draft.checkpoint.next")}</div>
              <div className="space-y-1.5">
                {(["draft.next1", "draft.next2", "draft.next3"] as const).map((key) => (
                  <label key={key} className="flex items-start gap-2 cursor-pointer">
                    <input type="checkbox" className="mt-1" checked={next.includes(key)} onChange={() => toggle(next, setNext, key)} />
                    <span className="text-lab-ink">{t(key)}</span>
                  </label>
                ))}
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button tone="primary" disabled>{t("draft.checkpoint.go")} ({next.length})</Button>
                <Button disabled>{t("draft.checkpoint.end")}</Button>
              </div>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
