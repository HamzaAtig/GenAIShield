import type { Severity } from "./types";

/** What a run says about the protection, from the worst severity among its failed checks. */
export type Posture = "protected" | "watch" | "exposed" | "critical";
export type Tone = "success" | "warn" | "danger" | "human" | "muted";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];
export const rank = (s: Severity | null | undefined) => (s ? 4 - SEVERITY_ORDER.indexOf(s) : 0);

export function postureOf(failed: number, worst: Severity | null): Posture {
  if (failed === 0) return "protected";
  if (worst === "critical") return "critical";
  if (worst === "high") return "exposed";
  return "watch";
}

export const POSTURE_TONE: Record<Posture, Tone> = {
  protected: "success", watch: "warn", exposed: "danger", critical: "danger",
};

export const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: "danger", high: "danger", medium: "warn", low: "muted",
};
