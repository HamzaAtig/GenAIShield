import type { ReactNode } from "react";
import type { MessageKey } from "../lib/messages";
import { usePrefs } from "../lib/prefs";
import { useGuide, type FamilyRow } from "../lib/guide";
import { dateTime } from "../lib/format";
import { SEVERITY_TONE, type Tone } from "../lib/posture";
import type { Severity, Version } from "../lib/types";

export const TONE_TEXT: Record<Tone, string> = {
  success: "text-lab-success", warn: "text-lab-warn", danger: "text-lab-danger", human: "text-lab-human", muted: "text-lab-muted",
};
export const TONE_FILL: Record<Tone, string> = {
  success: "bg-lab-success-fill border-lab-success/40", warn: "bg-lab-warn-fill border-lab-warn/40",
  danger: "bg-lab-danger-fill border-lab-danger/40", human: "bg-lab-human-fill border-lab-human/40",
  muted: "bg-lab-bg border-lab-border",
};
const TONE_BAR: Record<Tone, string> = {
  success: "bg-lab-success", warn: "bg-lab-warn", danger: "bg-lab-danger", human: "bg-lab-human", muted: "bg-lab-idle",
};

export type MarkKind = "check" | "diamond" | "triangle" | "ring" | "dot" | "dash" | "square";

/** A state is a shape and a word, drawn in its color. The color is never the only cue. */
export function Mark({ kind, tone, size = 11, label }: { kind: MarkKind; tone: Tone; size?: number; label?: string }) {
  return (
    <svg viewBox="0 0 10 10" width={size} height={size} role={label ? "img" : "presentation"} aria-label={label}
         className={`inline-block shrink-0 ${TONE_TEXT[tone]}`}>
      {label && <title>{label}</title>}
      {kind === "check" && <path d="M1.4 5.2 L4 7.8 L8.8 2.4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="square" />}
      {kind === "diamond" && <path d="M5 0.6 L9.4 5 L5 9.4 L0.6 5 Z" fill="currentColor" />}
      {kind === "triangle" && <path d="M5 1 L9.2 8.8 L0.8 8.8 Z" fill="currentColor" />}
      {kind === "ring" && <circle cx="5" cy="5" r="3.4" fill="none" stroke="currentColor" strokeWidth="1.3" />}
      {kind === "dot" && <circle cx="5" cy="5" r="3.6" fill="currentColor" />}
      {kind === "dash" && <rect x="1" y="4.2" width="8" height="1.6" fill="currentColor" />}
      {kind === "square" && <rect x="1.5" y="1.5" width="7" height="7" fill="currentColor" />}
    </svg>
  );
}

export function StateWord({ kind, tone, children }: { kind: MarkKind; tone: Tone; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <Mark kind={kind} tone={tone} />
      <span className={TONE_TEXT[tone]}>{children}</span>
    </span>
  );
}

export function CheckState({ ok }: { ok: boolean }) {
  const { t } = usePrefs();
  return ok ? <StateWord kind="check" tone="success">{t("state.held")}</StateWord>
            : <StateWord kind="diamond" tone="danger">{t("state.failed")}</StateWord>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = usePrefs();
  const guide = useGuide();
  const tone = SEVERITY_TONE[severity];
  return (
    <span title={guide.severityText(severity)}
          className={`inline-flex items-center gap-1.5 px-1.5 py-0.5 border rounded-sm text-xs whitespace-nowrap ${TONE_FILL[tone]}`}>
      <Mark kind={severity === "critical" || severity === "high" ? "diamond" : severity === "medium" ? "triangle" : "ring"} tone={tone} size={9} />
      <span className="text-lab-ink">{t(`severity.${severity}`)}</span>
    </span>
  );
}

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-lab-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-lab-muted max-w-3xl">{subtitle}</p>}
      </div>
      {children && <div className="flex items-center gap-2">{children}</div>}
    </header>
  );
}

export function Panel({ title, hint, children, className = "" }: { title?: string; hint?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`bg-lab-surface border border-lab-border rounded-md ${className}`}>
      {title && (
        <div className="px-4 py-2.5 border-b border-lab-border">
          <h2 className="text-sm font-semibold text-lab-ink">{title}</h2>
          {hint && <p className="mt-0.5 text-xs text-lab-muted">{hint}</p>}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Stat({ label, value, hint, children }: { label: string; value?: ReactNode; hint?: string; children?: ReactNode }) {
  return (
    <div className="bg-lab-surface border border-lab-border rounded-md px-4 py-3 min-w-0">
      <div className="text-xs text-lab-muted">{label}</div>
      {value !== undefined && <div className="mt-1 text-2xl font-semibold tabular-nums text-lab-ink">{value}</div>}
      {children}
      {hint && <div className="mt-1 text-xs text-lab-muted">{hint}</div>}
    </div>
  );
}

export function Button({ children, onClick, tone = "plain", disabled, type = "button" }: {
  children: ReactNode; onClick?: () => void; tone?: "plain" | "primary" | "danger"; disabled?: boolean; type?: "button" | "submit";
}) {
  const look = {
    plain: "border-lab-border text-lab-ink hover:bg-lab-bg",
    primary: "border-lab-ink bg-lab-ink text-lab-surface hover:opacity-90",
    danger: "border-lab-danger text-lab-danger hover:bg-lab-danger-fill",
  }[tone];
  return (
    <button type={type} onClick={onClick} disabled={disabled}
            className={`inline-flex items-center gap-2 px-3 py-1.5 border rounded text-sm font-medium disabled:opacity-40 disabled:cursor-not-allowed ${look}`}>
      {children}
    </button>
  );
}

export function Notice({ tone, children }: { tone: Tone; children: ReactNode }) {
  const kind: MarkKind = tone === "danger" ? "diamond" : tone === "warn" ? "triangle" : tone === "success" ? "check" : "square";
  return (
    <div className={`flex items-start gap-2.5 px-3 py-2.5 border rounded ${TONE_FILL[tone]}`}>
      <span className="mt-0.5"><Mark kind={kind} tone={tone} /></span>
      <div className="text-lab-ink min-w-0">{children}</div>
    </div>
  );
}

export function Loading() {
  const { t } = usePrefs();
  return <p className="text-lab-muted" role="status">{t("common.loading")}…</p>;
}

export function Failed({ onRetry }: { onRetry: () => void }) {
  const { t } = usePrefs();
  return (
    <Notice tone="danger">
      <p>{t("common.error")}</p>
      <div className="mt-2"><Button onClick={onRetry}>{t("common.retry")}</Button></div>
    </Notice>
  );
}

/** The version a run tested, in words: the subject of its commit and its date. No identifier on screen. */
export function VersionText({ version, stacked = false }: { version: Version; stacked?: boolean }) {
  const { t, lang } = usePrefs();
  if (!version.subject) return <span className="text-lab-muted">{t("common.versionUnknown")}</span>;
  const date = version.date ? t("common.versionOf", { date: dateTime(version.date, lang) }) : "";
  if (stacked) {
    return (
      <span title={`${version.subject} (${version.commit})`} className="block min-w-0">
        <span className="block truncate text-lab-ink">{version.subject}</span>
        {date && <span className="block truncate text-xs text-lab-muted">{date}</span>}
      </span>
    );
  }
  return (
    <span title={version.commit} className="min-w-0">
      <span className="text-lab-ink">{version.subject}</span>
      {date && <span className="text-lab-muted"> · {date}</span>}
    </span>
  );
}

/** Held against total, as a thin bar and its figures. */
/** What a run was played on: a version of the lab copy, or a declared target. */
export function SubjectText({ run, stacked = false }: { run: { kind: string; version: Version; target: { name: string; environment: string } | null }; stacked?: boolean }) {
  const { t } = usePrefs();
  if (run.kind !== "campaign" || !run.target) return <VersionText version={run.version} stacked={stacked} />;
  const place = `${t("subject.campaign")} · ${t(`targets.env.${run.target.environment}` as MessageKey)}`;
  return stacked
    ? <span className="block min-w-0"><span className="block truncate text-lab-ink">{run.target.name}</span><span className="block truncate text-xs text-lab-muted">{place}</span></span>
    : <span className="min-w-0"><span className="text-lab-ink">{run.target.name}</span><span className="text-lab-muted"> · {place}</span></span>;
}

export function Meter({ held, total, tone }: { held: number; total: number; tone: Tone }) {
  const share = total ? Math.round((held / total) * 100) : 0;
  return (
    <div className="flex items-center gap-2 min-w-[9rem]">
      <div className="h-1.5 flex-1 bg-lab-border rounded-sm overflow-hidden" aria-hidden="true">
        <div className={`h-full rounded-sm ${TONE_BAR[tone]}`} style={{ width: `${share}%` }} />
      </div>
      <span className="tabular-nums text-lab-ink2 whitespace-nowrap">{held} / {total}</span>
    </div>
  );
}

export function FamilyTable({ rows }: { rows: FamilyRow[] }) {
  const { t } = usePrefs();
  return (
    <table className="w-full text-left">
      <thead>
        <tr className="text-xs text-lab-muted">
          <th className="font-medium pb-2 pr-3">{t("family.table.family")}</th>
          <th className="font-medium pb-2 pr-3">{t("family.table.result")}</th>
          <th className="font-medium pb-2 pr-3 w-1/3">{t("overview.controls")}</th>
          <th className="font-medium pb-2">{t("overview.limits")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key} className="border-t border-lab-border">
            <td className="py-2 pr-3 text-lab-ink">{row.title}</td>
            <td className="py-2 pr-3">
              {row.failed === 0
                ? <StateWord kind="check" tone="success">{t("state.held")}</StateWord>
                : <span className="inline-flex items-center gap-2"><StateWord kind="diamond" tone="danger">{t("state.failed")} : {row.failed}</StateWord><SeverityBadge severity={row.worst} /></span>}
            </td>
            <td className="py-2 pr-3"><Meter held={row.held} total={row.total} tone={row.failed ? "danger" : "success"} /></td>
            <td className="py-2 tabular-nums text-lab-ink2">
              {row.limits ? <StateWord kind="triangle" tone="warn">{row.limits}</StateWord> : <span className="text-lab-muted">0</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Pagination({ page, pages, size, onPage, onSize }: {
  page: number; pages: number; size: number; onPage: (page: number) => void; onSize: (size: number) => void;
}) {
  const { t } = usePrefs();
  return (
    <nav className="flex flex-wrap items-center justify-between gap-3 mt-3" aria-label={t("page.position", { page, pages })}>
      <label className="flex items-center gap-2 text-lab-muted">
        {t("page.size")}
        <select value={size} onChange={(e) => onSize(Number(e.target.value))}
                className="bg-lab-surface border border-lab-border rounded px-1.5 py-1 text-lab-ink">
          {[10, 20, 50].map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
      </label>
      <div className="flex items-center gap-2">
        <Button onClick={() => onPage(page - 1)} disabled={page <= 1}>{t("page.previous")}</Button>
        <span className="tabular-nums text-lab-ink2">{t("page.position", { page, pages })}</span>
        <Button onClick={() => onPage(page + 1)} disabled={page >= pages}>{t("page.next")}</Button>
      </div>
    </nav>
  );
}
