import { Link } from "react-router-dom";
import { usePrefs } from "../lib/prefs";
import { duration } from "../lib/format";
import type { MessageKey } from "../lib/messages";
import type { Tone } from "../lib/posture";
import type { LaunchState, StepState } from "../lib/types";
import { Button, Mark, Notice, Panel, type MarkKind } from "./ui";

const STEP_LOOK: Record<StepState, { kind: MarkKind; tone: Tone }> = {
  pending: { kind: "ring", tone: "muted" },
  running: { kind: "dot", tone: "human" },
  done: { kind: "check", tone: "success" },
  failed: { kind: "diamond", tone: "danger" },
  stopped: { kind: "dash", tone: "muted" },
};
const STATE_TONE: Record<LaunchState["run"]["state"], Tone> = {
  idle: "muted", running: "human", waiting: "warn", done: "success", failed: "danger", stopped: "warn",
};

/** The steps of the test that runs, or of the last one, and the way to its result. */
export function RunProgress({ run }: { run: LaunchState["run"] }) {
  const { t, lang } = usePrefs();
  const words = run.kind === "campaign" ? "campaign" : "launch";
  return (
    <Panel title={t("launch.progress")}>
      <div className="mb-3"><Notice tone={STATE_TONE[run.state]}>{t(`${words}.state.${run.state}` as MessageKey)}</Notice></div>
      <ol className="space-y-2" aria-live="polite">
        {run.steps.map((step) => {
          const look = STEP_LOOK[step.state];
          return (
            <li key={step.name} className="flex items-center gap-2.5">
              <Mark kind={look.kind} tone={look.tone} label={t(`launch.stepstate.${step.state}`)} />
              <span className={step.state === "pending" ? "text-lab-muted" : "text-lab-ink"}>{t(`launch.step.${step.name}` as MessageKey)}</span>
              <span className="ml-auto text-xs text-lab-muted tabular-nums whitespace-nowrap">
                {t(`launch.stepstate.${step.state}`)}{step.seconds !== null ? ` · ${duration(step.seconds, lang)}` : ""}
              </span>
            </li>
          );
        })}
      </ol>
      {run.resultId && run.state !== "running" && (
        <div className="mt-4"><Link to={`/runs/${run.resultId}`}><Button tone="primary">{t("launch.result")}</Button></Link></div>
      )}
    </Panel>
  );
}

export function RunLog({ run }: { run: LaunchState["run"] }) {
  const { t } = usePrefs();
  if (run.log.length === 0) return null;
  return (
    <details className="mt-4 bg-lab-surface border border-lab-border rounded-md" open={run.state === "failed"}>
      <summary className="px-4 py-2.5 cursor-pointer text-sm font-semibold text-lab-ink">{t("launch.log")}</summary>
      <pre className="px-4 pb-4 text-xs font-mono text-lab-ink2 whitespace-pre-wrap break-words max-h-80 overflow-y-auto">{run.log.join("\n")}</pre>
    </details>
  );
}
