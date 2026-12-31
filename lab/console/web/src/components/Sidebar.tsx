import { NavLink } from "react-router-dom";
import { BookOpen, Crosshair, FileText, History, LayoutDashboard, ListChecks, Play, SlidersHorizontal, type LucideIcon } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import type { MessageKey } from "../lib/messages";
import type { ThemeChoice } from "../lib/theme";
import type { Lang } from "../lib/types";
import { Mark } from "./ui";

interface Item { path: string; label: MessageKey; Icon: LucideIcon; end?: boolean }

// Grouped by what the person is doing: reading results, preparing a test, understanding.
const groups: { title: MessageKey; items: Item[] }[] = [
  { title: "nav.results", items: [
    { path: "/", label: "nav.overview", Icon: LayoutDashboard, end: true },
    { path: "/runs/latest", label: "nav.latest", Icon: FileText },
    { path: "/history", label: "nav.history", Icon: History },
  ] },
  { title: "nav.prepare", items: [
    { path: "/targets", label: "nav.targets", Icon: Crosshair },
    { path: "/catalogue", label: "nav.catalogue", Icon: ListChecks },
    { path: "/modes", label: "nav.modes", Icon: SlidersHorizontal },
    { path: "/launch", label: "nav.launch", Icon: Play },
  ] },
  { title: "nav.understand", items: [
    { path: "/references", label: "nav.references", Icon: BookOpen },
  ] },
];

/** The mark of the product: a shield cut by a check. */
function BrandMark() {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
         strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="text-lab-ink">
      <path d="M12 3 L20 6 V12 C20 16.5 16.6 19.8 12 21 C7.4 19.8 4 16.5 4 12 V6 Z" />
      <path d="M8.5 12 L11 14.5 L15.5 9.5" />
    </svg>
  );
}

function Choice<T extends string>({ label, value, options, onChange }: {
  label: string; value: T; options: { value: T; label: string }[]; onChange: (value: T) => void;
}) {
  return (
    <div>
      <div className="mb-1 text-[11px] font-medium text-lab-muted">{label}</div>
      <div className="flex border border-lab-border rounded overflow-hidden" role="group" aria-label={label}>
        {options.map((option) => (
          <button key={option.value} type="button" onClick={() => onChange(option.value)} aria-pressed={value === option.value}
                  className={`flex-1 px-1.5 py-1 text-xs ${value === option.value ? "bg-lab-ink text-lab-surface" : "text-lab-ink2 hover:bg-lab-bg"}`}>
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export default function Sidebar({ running }: { running: boolean }) {
  const { t, lang, setLang, theme, setTheme } = usePrefs();
  return (
    <aside className="w-56 shrink-0 bg-lab-surface border-r border-lab-border flex flex-col h-screen sticky top-0">
      <div className="flex items-center gap-2.5 px-4 h-14 border-b border-lab-border">
        <BrandMark />
        <div className="min-w-0 leading-tight">
          <div className="font-semibold text-lab-ink tracking-tight">{t("app.name")}</div>
          <div className="text-[11px] text-lab-muted truncate">{t("app.tagline")}</div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto py-3">
        {groups.map((group) => (
          <div key={group.title} className="mb-4">
            <div className="px-4 mb-1 text-[11px] font-medium text-lab-muted">{t(group.title)}</div>
            {group.items.map(({ path, label, Icon, end }) => (
              <NavLink key={path} to={path} end={end}
                       className={({ isActive }) =>
                         `flex items-center gap-2.5 px-4 py-1.5 border-l-2 ${isActive
                           ? "border-lab-ink bg-lab-bg text-lab-ink font-medium"
                           : "border-transparent text-lab-ink2 hover:bg-lab-bg hover:text-lab-ink"}`}>
                <Icon size={15} strokeWidth={1.8} aria-hidden="true" />
                <span className="truncate">{t(label)}</span>
                {path === "/launch" && running && (
                  <span className="ml-auto"><Mark kind="dot" tone="human" label={t("nav.running")} /></span>
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-lab-border space-y-3">
        <Choice<Lang> label={t("prefs.language")} value={lang} onChange={setLang}
                      options={[{ value: "fr", label: "Français" }, { value: "en", label: "English" }]} />
        <Choice<ThemeChoice> label={t("prefs.theme")} value={theme} onChange={setTheme}
                             options={[{ value: "light", label: t("prefs.light") }, { value: "dark", label: t("prefs.dark") },
                                       { value: "system", label: t("prefs.system") }]} />
      </div>
    </aside>
  );
}
