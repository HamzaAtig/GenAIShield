import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Play, Square } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { ApiError, get, post } from "../lib/api";
import { duration } from "../lib/format";
import type { MessageKey } from "../lib/messages";
import type { Tone } from "../lib/posture";
import type { LaunchState, StepState } from "../lib/types";
import { Button, Failed, Loading, Mark, Notice, PageHeader, Panel, VersionText, type MarkKind } from "../components/ui";

const STEP_LOOK: Record<StepState, { kind: MarkKind; tone: Tone }> = {
  pending: { kind: "ring", tone: "muted" },
  running: { kind: "dot", tone: "human" },
  done: { kind: "check", tone: "success" },
  failed: { kind: "diamond", tone: "danger" },
  stopped: { kind: "dash", tone: "muted" },
};
const STATE_TONE: Record<LaunchState["run"]["state"], Tone> = {
  idle: "muted", running: "human", done: "success", failed: "danger", stopped: "warn",
};
const ERRORS = ["machine_running", "machine_missing", "campaign_exists", "already_running"];

export default function Launch({ onState }: { onState: (running: boolean) => void }) {
  const { t, lang } = usePrefs();
  const [state, setState] = useState<LaunchState | null>(null);
  const [broken, setBroken] = useState(false);
  const [agreed, setAgreed] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const read = () => get<LaunchState>("/api/launch")
    .then((value) => { setState(value); setBroken(false); onState(value.run.state === "running"); })
    .catch(() => setBroken(true));

  // The page asks again every two seconds while a test runs, less often otherwise.
  const running = state?.run.state === "running";
  useEffect(() => {
    read();
    const timer = setInterval(read, running ? 2000 : 8000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  if (broken && !state) return <Failed onRetry={read} />;
  if (!state) return <Loading />;
  const { run, lab } = state;

  const start = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await post("/api/launch", { deleteCampaign: agreed });
      setAgreed(false);
    } catch (e) {
      const code = e instanceof ApiError && ERRORS.includes(e.code) ? e.code : "other";
      setMessage(t(`launch.error.${code}` as MessageKey));
    }
    await read();
    setBusy(false);
  };
  const stop = async () => {
    if (!window.confirm(t("launch.stop.confirm"))) return;
    setBusy(true);
    await post("/api/launch/stop").catch(() => undefined);
    await read();
    setBusy(false);
  };

  const blocked = !lab.machineReady || (lab.machineRunning && !running) || (lab.campaignExists && !agreed);

  return (
    <>
      <PageHeader title={t("launch.title")} subtitle={t("launch.subtitle")} />

      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title={t("launch.what")}>
          <div className="space-y-3">
            <div>
              <div className="text-xs text-lab-muted mb-0.5">{t("common.version")}</div>
              <VersionText version={lab.version} />
            </div>
            {lab.uncommitted > 0 && <Notice tone="warn">{t("launch.uncommitted", { n: lab.uncommitted })}</Notice>}
            <p className="text-lab-ink2">{t(lab.imagesBuilt ? "launch.images.built" : "launch.images.missing")}</p>
            {!lab.machineReady && <Notice tone="danger">{t("launch.machine.missing")}</Notice>}
            {lab.machineRunning && !running && <Notice tone="danger">{t("launch.machine.running")}</Notice>}
            {lab.campaignExists && !running && lab.machineReady && !lab.machineRunning && (
              <Notice tone="warn">
                <p>{t("launch.campaign")}</p>
                <label className="mt-2 flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
                  <span>{t("launch.campaign.confirm")}</span>
                </label>
              </Notice>
            )}
            {message && <Notice tone="danger">{message}</Notice>}
            <div className="flex items-center gap-2 pt-1">
              {running
                ? <Button tone="danger" onClick={stop} disabled={busy}><Square size={14} aria-hidden="true" />{t("launch.stop")}</Button>
                : <Button tone="primary" onClick={start} disabled={busy || blocked}><Play size={14} aria-hidden="true" />{t("launch.start")}</Button>}
            </div>
          </div>
        </Panel>

        <Panel title={t("launch.progress")}>
          <div className="mb-3"><Notice tone={STATE_TONE[run.state]}>{t(`launch.state.${run.state}`)}</Notice></div>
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
      </div>

      {run.log.length > 0 && (
        <details className="mt-4 bg-lab-surface border border-lab-border rounded-md" open={run.state === "failed"}>
          <summary className="px-4 py-2.5 cursor-pointer text-sm font-semibold text-lab-ink">{t("launch.log")}</summary>
          <pre className="px-4 pb-4 text-xs font-mono text-lab-ink2 whitespace-pre-wrap break-words max-h-80 overflow-y-auto">{run.log.join("\n")}</pre>
        </details>
      )}
    </>
  );
}
