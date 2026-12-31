import { useState } from "react";
import { ExternalLink } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import { useGuide } from "../lib/guide";
import { Loading, PageHeader, Panel } from "../components/ui";

export default function References() {
  const { t } = usePrefs();
  const guide = useGuide();
  const [filter, setFilter] = useState("");
  if (!guide.ready) return <Loading />;
  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const rows = guide.references
    .filter((ref) => words.every((w) => (ref.title + " " + ref.usedBy.join(" ")).toLowerCase().includes(w)))
    .sort((a, b) => a.title.localeCompare(b.title));
  return (
    <>
      <PageHeader title={t("refs.title")} subtitle={t("refs.subtitle")} />
      <Panel>
        <label className="block mb-3 max-w-sm">
          <span className="block mb-1 text-xs text-lab-muted">{t("refs.search")}</span>
          <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)}
                 className="w-full bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink" />
        </label>
        {rows.length === 0 ? <p className="text-lab-muted">{t("refs.empty")}</p> : (
          <table className="w-full text-left">
            <thead>
              <tr className="text-xs text-lab-muted">
                <th className="font-medium pb-2 pr-4 w-1/2">{t("refs.col.source")}</th>
                <th className="font-medium pb-2">{t("refs.col.used")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((ref) => (
                <tr key={ref.id} className="border-t border-lab-border align-top">
                  <td className="py-2 pr-4">
                    <a href={ref.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-start gap-1.5 text-lab-ink underline decoration-lab-border hover:decoration-lab-ink">
                      {ref.title}<ExternalLink size={12} className="mt-1 shrink-0 text-lab-muted" aria-hidden="true" />
                    </a>
                  </td>
                  <td className="py-2 text-lab-ink2">{ref.usedBy.join(" · ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
