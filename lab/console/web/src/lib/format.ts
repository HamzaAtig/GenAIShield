import type { Lang } from "./types";

const LOCALE: Record<Lang, string> = { en: "en-GB", fr: "fr-FR" };

/** "2026-12-31T04:02:05", the local time of the Mac that ran the lab. */
export function dateTime(at: string, lang: Lang): string {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return at;
  return new Intl.DateTimeFormat(LOCALE[lang], { dateStyle: "medium", timeStyle: "short" }).format(d);
}

export function dayShort(at: string, lang: Lang): string {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return at;
  return new Intl.DateTimeFormat(LOCALE[lang], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(d);
}

export function duration(seconds: number | null | undefined, lang: Lang): string {
  if (seconds === null || seconds === undefined) return lang === "fr" ? "non mesurée" : "not measured";
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest ? `${minutes} min ${rest} s` : `${minutes} min`;
}
