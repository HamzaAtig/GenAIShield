export type Severity = "critical" | "high" | "medium" | "low";
export type Lang = "en" | "fr";

export interface Verdict { finding: string; name: string; ok: boolean; detail: string }
export interface Limit { finding: string; name: string; held: boolean; detail: string }
export interface CheckRef { finding: string; name: string }
export interface Version { commit: string; subject: string; date: string }

export interface RunSummary {
  id: string;
  at: string;
  mode: string;
  passed: number;
  total: number;
  failed: number;
  limits: number;
  worst: Severity | null;
  duration: number | null;
  version: Version;
}

export interface Changes { regressed: CheckRef[]; fixed: CheckRef[]; added: CheckRef[]; removed: CheckRef[] }

/** The run as the API sends it: `limits` is the list, where a summary has the count. */
export interface RunDetail extends Omit<RunSummary, "limits"> {
  verdicts: Verdict[];
  limits: Limit[];
  previous: RunSummary | null;
  next: string | null;
  changes: Changes | null;
}

export interface RunPage { total: number; page: number; pages: number; size: number; items: RunSummary[] }
export interface Overview { latest: RunDetail | null; trend: RunSummary[] }

export interface GuideGroup {
  title: string;
  goal?: string;
  how?: string;
  attack: string;
  control: string;
  fix: string;
  limits?: string;
  family?: string;
  severity?: Severity;
  read?: string[];
}
export interface GuideLang {
  families: Record<string, string>;
  severities: Record<string, string>;
  groups: Record<string, GuideGroup>;
  references?: Record<string, { title: string; url: string }>;
  checks?: Record<string, string>;
}
export interface Guides { en: GuideLang; fr: GuideLang }

export type StepState = "pending" | "running" | "done" | "failed" | "stopped";
export interface LaunchState {
  run: {
    state: "idle" | "running" | "done" | "failed" | "stopped";
    startedAt: string | null;
    endedAt: string | null;
    resultId: string | null;
    exitCode: number | null;
    steps: { name: string; state: StepState; seconds: number | null }[];
    log: string[];
  };
  lab: {
    version: Version;
    uncommitted: number;
    imagesBuilt: boolean;
    machineReady: boolean;
    machineRunning: boolean;
    campaignExists: boolean;
    demo?: boolean;
  };
}
