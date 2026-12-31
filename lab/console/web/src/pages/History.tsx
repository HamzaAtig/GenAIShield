import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Search } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { useData } from "../lib/useData";
import { dateTime, duration } from "../lib/format";
import type { RunPage, Subject } from "../lib/types";
import { Button, Failed, Loading, PageHeader, Pagination, Panel, SeverityBadge, StateWord, SubjectText } from "../components/ui";

const FIELD = "bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink placeholder:text-lab-muted";

export default function History() {
  const { t, lang } = usePrefs();
  const navigate = useNavigate();
  // The filters live in the address: a filtered list can be bookmarked and survives a reload.
  const [params, setParams] = useSearchParams();
  const [typed, setTyped] = useState(params.get("q") ?? "");

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key);
    if (!("page" in changes)) next.delete("page");
    setParams(next, { replace: true });
  };

  // Searching waits for a pause in the typing.
  useEffect(() => {
    const timer = setTimeout(() => { if (typed !== (params.get("q") ?? "")) set({ q: typed }); }, 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [typed]);

  const query = new URLSearchParams({
    q: params.get("q") ?? "", from: params.get("from") ?? "", to: params.get("to") ?? "",
    status: params.get("status") ?? "all", page: params.get("page") ?? "1", size: params.get("size") ?? "10",
    subject: params.get("subject") ?? "",
  });
  const { data: subjects } = useData<{ items: Subject[] }>("/api/subjects");
  const { data, error, loading, reload } = useData<RunPage>(`/api/runs?${query}`);
  const filtered = ["q", "from", "to", "status", "subject"].some((key) => params.get(key));

  return (
    <>
      <PageHeader title={t("history.title")} subtitle={t("history.subtitle")} />

      <Panel className="mb-4">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex-1 min-w-[16rem]">
            <span className="block mb-1 text-xs text-lab-muted">{t("history.search")}</span>
            <span className="relative block">
              <Search size={14} className="absolute left-2 top-1/2 -translate-y-1/2 text-lab-muted" aria-hidden="true" />
              <input type="search" value={typed} onChange={(e) => setTyped(e.target.value)}
                     placeholder={t("history.search.hint")} className={`${FIELD} w-full pl-7`} />
            </span>
          </label>
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("history.from")}</span>
            <input type="date" value={params.get("from") ?? ""} max={params.get("to") ?? undefined}
                   onChange={(e) => set({ from: e.target.value })} className={FIELD} />
          </label>
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("history.to")}</span>
            <input type="date" value={params.get("to") ?? ""} min={params.get("from") ?? undefined}
                   onChange={(e) => set({ to: e.target.value })} className={FIELD} />
          </label>
          {(subjects?.items.length ?? 0) > 1 && (
            <label>
              <span className="block mb-1 text-xs text-lab-muted">{t("history.subject")}</span>
              <select value={params.get("subject") ?? ""} onChange={(e) => set({ subject: e.target.value })} className={`${FIELD} max-w-[14rem]`}>
                <option value="">{t("history.subject.all")}</option>
                {subjects!.items.map((s) => <option key={s.id} value={s.id}>{s.kind === "battery" ? t("targets.lab") : s.name}</option>)}
              </select>
            </label>
          )}
          <label>
            <span className="block mb-1 text-xs text-lab-muted">{t("history.status")}</span>
            <select value={params.get("status") ?? "all"} onChange={(e) => set({ status: e.target.value === "all" ? "" : e.target.value })} className={FIELD}>
              <option value="all">{t("history.status.all")}</option>
              <option value="failing">{t("history.status.failing")}</option>
              <option value="clean">{t("history.status.clean")}</option>
            </select>
          </label>
          <Button onClick={() => { setTyped(""); setParams(new URLSearchParams(), { replace: true }); }} disabled={!filtered}>
            {t("history.reset")}
          </Button>
        </div>
      </Panel>

      {error !== null ? <Failed onRetry={reload} /> : !data ? <Loading /> : (
        <Panel>
          <div className="mb-2 text-xs text-lab-muted" aria-live="polite">{t("history.count", { total: data.total })}</div>
          {data.items.length === 0 ? <p className="text-lab-muted py-6 text-center">{t("history.empty")}</p> : (
            <div className={`overflow-x-auto ${loading ? "opacity-60" : ""}`}>
              <table className="w-full table-fixed text-left">
                <colgroup>
                  <col className="w-[9.5rem]" /><col /><col className="w-[11.5rem]" />
                  <col className="w-[6.5rem]" /><col className="hidden xl:table-column w-[4.5rem]" /><col className="hidden xl:table-column w-[7rem]" />
                </colgroup>
                <thead>
                  <tr className="text-xs text-lab-muted">
                    <th className="font-medium pb-2 pr-3">{t("history.col.date")}</th>
                    <th className="font-medium pb-2 pr-3">{t("history.col.version")}</th>
                    <th className="font-medium pb-2 pr-3">{t("history.col.result")}</th>
                    <th className="font-medium pb-2 pr-3">{t("history.col.severity")}</th>
                    <th className="hidden xl:table-cell font-medium pb-2 pr-3 text-right">{t("history.col.limits")}</th>
                    <th className="hidden xl:table-cell font-medium pb-2 text-right">{t("history.col.duration")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((run) => (
                    <tr key={run.id} tabIndex={0} role="link"
                        onClick={() => navigate(`/runs/${run.id}`)}
                        onKeyDown={(e) => { if (e.key === "Enter") navigate(`/runs/${run.id}`); }}
                        className="border-t border-lab-border cursor-pointer hover:bg-lab-bg focus-visible:bg-lab-bg">
                      <td className="py-2 pr-3 whitespace-nowrap text-lab-ink">{dateTime(run.at, lang)}</td>
                      <td className="py-2 pr-3"><SubjectText run={run} stacked /></td>
                      <td className="py-2 pr-3">
                        {run.failed === 0
                          ? <StateWord kind="check" tone="success">{t("history.result.clean", { passed: run.passed, total: run.total })}</StateWord>
                          : <StateWord kind="diamond" tone="danger">{t("history.result.failing", { failed: run.failed, total: run.total })}</StateWord>}
                      </td>
                      <td className="py-2 pr-3">{run.worst ? <SeverityBadge severity={run.worst} /> : <span className="text-lab-muted">{t("common.none")}</span>}</td>
                      <td className="hidden xl:table-cell py-2 pr-3 text-right tabular-nums text-lab-ink2">{run.limits}</td>
                      <td className="hidden xl:table-cell py-2 text-right tabular-nums text-lab-ink2">{duration(run.duration, lang)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pagination page={data.page} pages={data.pages} size={data.size}
                      onPage={(page) => set({ page: String(page) })} onSize={(size) => set({ size: String(size) })} />
        </Panel>
      )}
    </>
  );
}
