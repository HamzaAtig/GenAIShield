import { usePrefs } from "../lib/prefs";
import type { Exchange } from "../lib/types";

/** The requests behind a result, as they were sent and answered. Secrets were replaced by a name before they were kept. */
export default function Exchanges({ ids, evidence }: { ids?: string[]; evidence: Exchange[] }) {
  const { t } = usePrefs();
  const shown = (ids ?? []).map((id) => evidence.find((e) => e.id === id)).filter((e): e is Exchange => Boolean(e));
  if (!shown.length) return <span className="text-lab-muted">{t("proof.none")}</span>;
  return (
    <details>
      <summary className="cursor-pointer text-lab-ink2 hover:text-lab-ink">{t("proof.show", { n: shown.length })}</summary>
      <ol className="mt-2 space-y-3">
        {shown.map((e) => (
          <li key={e.id} className="border border-lab-border rounded bg-lab-bg px-3 py-2 font-mono text-xs text-lab-ink2 break-all">
            <div className="text-lab-ink">{e.method} {e.url}</div>
            {Object.entries(e.sent).map(([name, value]) => <div key={name}>{name}: {value}</div>)}
            {e.sentBody && <div>{e.sentBody}</div>}
            <div className="mt-1.5 pt-1.5 border-t border-lab-border text-lab-ink">
              {e.status === 0 ? t("proof.noanswer") : `${t("proof.status")} ${e.status}`}
              <span className="text-lab-muted"> · {e.ms} ms</span>
            </div>
            {Object.entries(e.headers).map(([name, value]) => <div key={name} className="whitespace-pre-wrap">{name}: {value}</div>)}
            {e.body && <div className="mt-1 text-lab-muted">{e.body}</div>}
          </li>
        ))}
      </ol>
    </details>
  );
}
