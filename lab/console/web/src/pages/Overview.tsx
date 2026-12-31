import { Link, useSearchParams } from "react-router-dom";
import { usePrefs } from "../lib/prefs";
import { byFamily, bySeverity, useGuide } from "../lib/guide";
import { useData } from "../lib/useData";
import { dateTime } from "../lib/format";
import { POSTURE_TONE, postureOf } from "../lib/posture";
import type { Overview as OverviewData } from "../lib/types";
import { ChecksChart, FailuresChart } from "../components/charts";
import { Button, Failed, FamilyTable, Loading, Mark, Notice, PageHeader, Panel, SeverityBadge, Stat, StateWord, SubjectText, TONE_TEXT } from "../components/ui";

export default function Overview() {
  const { t, lang } = usePrefs();
  const guide = useGuide();
  // The subject lives in the address: the lab copy, or a target a campaign was played on.
  const [params, setParams] = useSearchParams();
  const { data, error, loading, reload } = useData<OverviewData>(`/api/overview?subject=${encodeURIComponent(params.get("subject") ?? "")}`);

  if (error !== null) return <Failed onRetry={reload} />;
  if (loading && !data) return <Loading />;
  const run = data?.latest;
  if (!run) {
    return (
      <>
        <PageHeader title={t("overview.title")} />
        <Panel title={t("overview.empty.title")}>
          <p className="text-lab-ink2 mb-3">{t("overview.empty.body")}</p>
          <Link to="/launch"><Button tone="primary">{t("nav.launch")}</Button></Link>
        </Panel>
      </>
    );
  }

  const posture = postureOf(run.failed, run.worst);
  const tone = POSTURE_TONE[posture];
  const openLimits = run.limits.filter((m) => !m.held);
  const priorities = bySeverity(guide, run.verdicts).slice(0, 3);
  const trend = data?.trend ?? [];
  const anyFailure = trend.some((r) => r.failed > 0);

  return (
    <>
      <PageHeader title={t("overview.title")} subtitle={t("overview.subtitle", { date: dateTime(run.at, lang) })}>
        {(data?.subjects.length ?? 0) > 1 && (
          <label className="flex items-center gap-2">
            <span className="text-xs text-lab-muted">{t("history.subject")}</span>
            <select value={data!.subject} onChange={(e) => setParams({ subject: e.target.value }, { replace: true })}
                    className="bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink max-w-[14rem]">
              {data!.subjects.map((s) => <option key={s.id} value={s.id}>{s.kind === "battery" ? t("targets.lab") : s.name}</option>)}
            </select>
          </label>
        )}
        <Link to={`/runs/${run.id}`}><Button>{t("common.open")}</Button></Link>
        <Link to="/launch"><Button tone="primary">{t("nav.launch")}</Button></Link>
      </PageHeader>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
        <div className="col-span-2 bg-lab-surface border border-lab-border rounded-md px-4 py-3">
          <div className="text-xs text-lab-muted">{t("overview.level")}</div>
          <div className={`mt-1 flex items-center gap-2 text-2xl font-semibold ${TONE_TEXT[tone]}`}>
            <Mark kind={posture === "protected" ? "check" : posture === "watch" ? "triangle" : "diamond"} tone={tone} size={18} />
            {t(`posture.${posture}`)}
          </div>
          <p className="mt-1 text-lab-ink2">{t(`posture.${posture}.text`)}</p>
        </div>
        <Stat label={t("overview.controls")} value={run.passed} hint={`${t("common.of")} ${run.total}`} />
        <Stat label={t("overview.tofix")} value={run.failed} />
        <Stat label={t("overview.limits")} value={openLimits.length} hint={t("overview.limits.hint")} />
      </div>

      <div className="mb-4 text-lab-muted">{t(run.kind === "campaign" ? "posture.caveat.campaign" : "posture.caveat")}</div>

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Panel title={t("overview.priorities")} className="lg:col-span-2">
          {priorities.length === 0 ? (
            <StateWord kind="check" tone="success">{t("overview.priorities.none")}</StateWord>
          ) : (
            <ol className="space-y-3">
              {priorities.map((v) => {
                const group = guide.group(v.finding);
                return (
                  <li key={v.finding + v.name} className="border-l-2 border-lab-danger pl-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-lab-ink">{group.title}</span>
                      <SeverityBadge severity={group.severity} />
                    </div>
                    <div className="text-lab-ink2">{guide.check(v.name)}</div>
                    <p className="mt-1 text-lab-muted">{group.fix}</p>
                  </li>
                );
              })}
            </ol>
          )}
        </Panel>

        <Panel title={t("overview.since")}>
          {!run.changes || !run.previous ? (
            <p className="text-lab-muted">{t("overview.since.none")}</p>
          ) : run.changes.regressed.length + run.changes.fixed.length + run.changes.added.length === 0 ? (
            <StateWord kind="dash" tone="muted">{t("overview.since.same")}</StateWord>
          ) : (
            <ul className="space-y-1.5">
              {run.changes.regressed.length > 0 && <li><StateWord kind="diamond" tone="danger">{t("overview.regressed", { n: run.changes.regressed.length })}</StateWord></li>}
              {run.changes.fixed.length > 0 && <li><StateWord kind="check" tone="success">{t("overview.fixed", { n: run.changes.fixed.length })}</StateWord></li>}
              {run.changes.added.length > 0 && <li><StateWord kind="ring" tone="muted">{t("overview.added", { n: run.changes.added.length })}</StateWord></li>}
            </ul>
          )}
          <div className="mt-3 pt-3 border-t border-lab-border text-xs">
            <div className="text-lab-muted mb-0.5">{t(run.kind === "campaign" ? "draft.target" : "common.version")}</div>
            <SubjectText run={run} />
          </div>
        </Panel>
      </div>

      <Panel title={t("ledger.title")} hint={t("ledger.hint")} className="mb-4">
        {(data?.ledger ?? []).length === 0 ? <p className="text-lab-muted">{t("ledger.none")}</p> : (
          <ul className="space-y-1.5">
            {data!.ledger!.slice(0, 12).map((e) => (
              <li key={e.finding + e.name} className="flex flex-wrap items-baseline gap-x-3">
                <StateWord kind={e.state === "open" ? "diamond" : "check"} tone={e.state === "open" ? "danger" : "success"}>
                  {t(e.state === "open" ? "ledger.open" : "ledger.fixed", { date: dateTime(e.since, lang) })}
                </StateWord>
                <span><span className="text-lab-ink">{guide.group(e.finding).title}</span> : <span className="text-lab-ink2">{guide.check(e.name)}</span></span>
                <span className="text-xs text-lab-muted">
                  {t("ledger.runs", { n: e.failedRuns })}{e.comebacks > 0 && ` · ${t("ledger.comebacks", { n: e.comebacks })}`}
                </span>
              </li>
            ))}
            {data!.ledger!.length > 12 && <li className="text-lab-muted">+ {data!.ledger!.length - 12}</li>}
          </ul>
        )}
      </Panel>

      <Panel title={t("overview.families")} className="mb-4">
        <FamilyTable rows={byFamily(guide, run.verdicts, run.limits)} />
      </Panel>

      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title={t("overview.trend.failures")}>
          {anyFailure ? <FailuresChart runs={trend} />
                      : <Notice tone="success">{t("overview.trend.failures.none", { n: trend.length })}</Notice>}
        </Panel>
        <Panel title={t("overview.trend.checks")} hint={t("overview.trend.hint")}>
          <ChecksChart runs={trend} />
        </Panel>
      </div>
      <p className="mt-3"><Link to="/history" className="underline text-lab-ink2 hover:text-lab-ink">{t("overview.table")}</Link></p>
    </>
  );
}
