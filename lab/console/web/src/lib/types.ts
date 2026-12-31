export type Severity = "critical" | "high" | "medium" | "low";
export type Lang = "en" | "fr";

export interface Verdict { finding: string; name: string; ok: boolean; detail: string; evidence?: string[] }
export interface Limit { finding: string; name: string; held: boolean; detail: string; evidence?: string[] }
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
  /** A run of the battery in the lab machine, or a campaign on a declared target. */
  kind: "battery" | "campaign";
  target: { id: string; name: string; environment: string } | null;
  /** The run this one plays again, when it is a retest. */
  retestOf?: string | null;
}

/** One request a check sent and what came back, kept without any secret. */
export interface Exchange {
  id: string; note: string; method: string; url: string; sent: Record<string, string>; sentBody: string;
  status: number; headers: Record<string, string>; body: string; ms: number;
}
export type Actor = "engine" | "llm" | "human";
export interface PlanRow {
  check: string; group: string; layer: string; state: "played" | "skipped"; reason: string; selectedBy: string[];
  /** Who decided: the engine, or who asked for a check the engine would have left aside. */
  by?: Actor;
}
/** One decision of the steering, as codes and counts. */
export interface Decision {
  actor: Actor; action: "retest" | "choose" | "propose" | "fallback";
  offered?: number; chosen?: number; added?: number; rejected?: number; reason?: string; of?: string;
  model?: string; tokensIn?: number | null; tokensOut?: number | null; ms?: number;
}
export interface Retest { fixed: CheckRef[]; open: CheckRef[]; notReplayed: CheckRef[] }
/** What the runs of one subject say of a check that failed at least once. */
export interface LedgerEntry {
  finding: string; name: string; state: "open" | "fixed"; since: string; sinceRun: string; firstFailed: string;
  failedRuns: number; comebacks: number;
}
export interface Fact { kind: string; value: string; evidence: string[]; technology: string | null; declared: boolean | null }
export interface Capability { id: string; by: string; check: string; evidence: string[] }
export interface ChainLink { cap: string; by: string; state: "reached" | "held" | "untested" | "later" }
export interface Chain { id: string; techs: string[]; links: ChainLink[]; reached: number; of: number; open: boolean; stoppedAt: number | null }
export interface Campaign {
  steering: string; layers: string[]; plan: PlanRow[]; stack: { declared: string[]; discovered: string[] };
  facts: Fact[]; notes: { code: string; about: string }[]; capabilities: Capability[]; chains: Chain[]; requests: number; evidence: Exchange[];
  decisions?: Decision[]; retest?: Retest | null;
}
export interface Subject { id: string; kind: "battery" | "campaign"; name: string; runs: number; latestAt: string }

/** What a campaign would play on a target, known before any request. */
export interface PreviewRow {
  check: string; group: string; layer: string; selectedBy: string[]; always: boolean; candidates: string[]; missing: string[];
  state: "ready" | "missing" | "discovery";
}
export interface Preview {
  blocked: string | null; layers: { id: string; written: boolean }[]; checks: PreviewRow[]; notes: { code: string; about: string }[];
}

export interface Changes { regressed: CheckRef[]; fixed: CheckRef[]; added: CheckRef[]; removed: CheckRef[] }

/** The run as the API sends it: `limits` is the list, where a summary has the count. */
export interface RunDetail extends Omit<RunSummary, "limits"> {
  verdicts: Verdict[];
  limits: Limit[];
  previous: RunSummary | null;
  next: string | null;
  changes: Changes | null;
  campaign?: Campaign;
}

export interface RunPage { total: number; page: number; pages: number; size: number; items: RunSummary[] }
export interface Overview { latest: RunDetail | null; trend: RunSummary[]; subject: string; subjects: Subject[]; ledger?: LedgerEntry[] }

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
  /** The layer of a target this group belongs to. The groups of the lab battery have none. */
  layer?: string;
  /** The correction in the words of a product, shown when the target is made of it. */
  fixBy?: Record<string, string>;
  /** The entries of the frameworks this group answers to, by framework. */
  maps?: Record<string, string[]>;
}
export interface Framework {
  title: string; short?: string; url: string; checked?: string;
  entries: Record<string, { title: string; label?: string; url?: string }>;
}
export interface GuideLang {
  families: Record<string, string>;
  severities: Record<string, string>;
  groups: Record<string, GuideGroup>;
  references?: Record<string, { title: string; url: string }>;
  checks?: Record<string, string>;
  layers?: Record<string, string>;
  frameworks?: Record<string, Framework>;
}
export interface Guides { en: GuideLang; fr: GuideLang }

export type StepState = "pending" | "running" | "done" | "failed" | "stopped";
export interface PlanProposalRow { check: string; group: string; layer: string; selectedBy: string[] }
export interface PlanProposal {
  target: string; layers: string[];
  technologies: { declared: string[]; discovered: string[] };
  checks: PlanProposalRow[];
}
export interface LaunchState {
  run: {
    state: "idle" | "running" | "waiting" | "done" | "failed" | "stopped";
    kind: "battery" | "campaign";
    target: { id: string; name: string } | null;
    startedAt: string | null;
    endedAt: string | null;
    resultId: string | null;
    exitCode: number | null;
    steps: { name: string; state: StepState; seconds: number | null }[];
    plan: PlanProposal | null;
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
