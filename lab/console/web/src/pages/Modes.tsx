import { Link } from "react-router-dom";
import { usePrefs } from "../lib/prefs";
import type { MessageKey } from "../lib/messages";
import { MODES, type Mode } from "../lib/modes";
import { Button, Mark, PageHeader, Panel } from "../components/ui";

export function ModeBadge({ mode }: { mode: Mode }) {
  const { t } = usePrefs();
  return mode.available
    ? <span className="inline-flex items-center gap-1.5 px-1.5 py-0.5 border border-lab-success/40 bg-lab-success-fill rounded-sm text-xs text-lab-ink"><Mark kind="check" tone="success" size={9} />{t("mock.available")}</span>
    : <span className="inline-flex items-center gap-1.5 px-1.5 py-0.5 border border-lab-border bg-lab-bg rounded-sm text-xs text-lab-ink2"><Mark kind="ring" tone="muted" size={9} />{t("mock.badge")}</span>;
}

function Line({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_1fr] gap-x-3">
      <dt className="text-xs text-lab-muted pt-0.5">{label}</dt>
      <dd className="text-lab-ink2">{children}</dd>
    </div>
  );
}

export default function Modes() {
  const { t } = usePrefs();
  const text = (mode: Mode, part: string) => t(`mode.${mode.id}.${part}` as MessageKey);
  return (
    <>
      <PageHeader title={t("modes.title")} subtitle={t("modes.subtitle")} />

      <Panel title={t("modes.steering.title")} className="mb-4">
        <div className="grid md:grid-cols-2 gap-4">
          {(["auto", "hitl"] as const).map((kind) => (
            <div key={kind}>
              <div className="font-medium text-lab-ink">{t(`steer.${kind}`)}</div>
              <p className="text-lab-ink2">{t(`steer.${kind}.text`)}</p>
            </div>
          ))}
        </div>
      </Panel>

      <div className="grid lg:grid-cols-2 gap-3">
        {MODES.map((mode, index) => (
          <article key={mode.id} className="bg-lab-surface border border-lab-border rounded-md p-4 flex flex-col">
            <div className="flex flex-wrap items-center gap-2 mb-3">
              <span className="text-lab-muted tabular-nums">{index + 1}</span>
              <h2 className="font-semibold text-lab-ink">{text(mode, "title")}</h2>
              <ModeBadge mode={mode} />
            </div>
            <dl className="space-y-2 flex-1">
              <Line label={t("modes.goal")}><span className="text-lab-ink">{text(mode, "goal")}</span></Line>
              <Line label={t("modes.what")}>{text(mode, "what")}</Line>
              <Line label={t("modes.how")}>{text(mode, "how")}</Line>
              <Line label={t("modes.steering")}>{t(mode.steering === "both" ? "steer.both" : "steer.none")}</Line>
              <Line label={t("modes.needs")}>{text(mode, "needs")}</Line>
              <Line label={t("modes.duration")}>{text(mode, "duration")}</Line>
              <Line label={t("modes.report")}>
                <ul className="list-disc ml-4 space-y-0.5">
                  {["report1", "report2", "report3"].map((part) => <li key={part}>{text(mode, part)}</li>)}
                </ul>
              </Line>
            </dl>
            <div className="mt-4">
              <Link to={`/launch?mode=${mode.id}`}><Button tone={mode.available ? "primary" : "plain"}>{t("modes.prepare")}</Button></Link>
            </div>
          </article>
        ))}
      </div>
    </>
  );
}
