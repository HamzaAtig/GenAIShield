import { useState } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, ArrowRight, ExternalLink, RotateCcw } from "lucide-react";
import { post } from "../lib/api";
import { usePrefs, type Role } from "../lib/prefs";
import { byFamily, bySeverity, useGuide, type Guide } from "../lib/guide";
import { useData } from "../lib/useData";
import { dateTime, duration } from "../lib/format";
import { POSTURE_TONE, postureOf, rank } from "../lib/posture";
import type { MessageKey } from "../lib/messages";
import type { CheckRef, RunDetail, RunPage } from "../lib/types";
import { said, useStack } from "../lib/stack";
import Exchanges from "../components/Exchanges";
import Trace from "../components/Trace";
import {
  Button, CheckState, Failed, FamilyTable, Loading, Mark, Notice, PageHeader, Panel, SeverityBadge, StateWord,
  SubjectText, TONE_TEXT,
} from "../components/ui";

const ROLES: Role[] = ["decider", "architect", "team"];

/** "/runs/latest" goes to the newest run. */
export function LatestRun() {
  const { t } = usePrefs();
  const { data, error, reload } = useData<RunPage>("/api/runs?size=1");
  if (error !== null) return <Failed onRetry={reload} />;
  if (!data) return <Loading />;
  if (data.items.length === 0) return <Panel title={t("overview.empty.title")}><p className="text-lab-ink2">{t("overview.empty.body")}</p></Panel>;
  return <Navigate to={`/runs/${data.items[0].id}`} replace />;
}

function References({ guide, tag }: { guide: Guide; tag: string }) {
  const refs = guide.group(tag).read.map((id) => guide.reference(id)).filter((r): r is { title: string; url: string } => Boolean(r));
  if (!refs.length) return null;
  return (
    <ul className="space-y-0.5">
      {refs.map((ref) => (
        <li key={ref.url}>
          <a href={ref.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-start gap-1.5 text-lab-ink2 underline decoration-lab-border hover:text-lab-ink">
            {ref.title}<ExternalLink size={11} className="mt-1 shrink-0" aria-hidden="true" />
          </a>
        </li>
      ))}
    </ul>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid md:grid-cols-[11rem_1fr] gap-x-4 gap-y-0.5">
      <dt className="text-xs text-lab-muted md:pt-0.5">{label}</dt>
      <dd className="text-lab-ink2 min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** The entries of ISO/IEC 27002, DORA, OWASP and MITRE a group answers to. */
function Frameworks({ guide, tag }: { guide: Guide; tag: string }) {
  const { t } = usePrefs();
  const entries = guide.frameworks(tag);
  if (!entries.length) return null;
  return (
    <Field label={t("team.frameworks")}>
      <ul className="flex flex-wrap gap-x-3 gap-y-0.5">
        {entries.map((e) => (
          <li key={e.framework + e.id}>
            <a href={e.url} target="_blank" rel="noreferrer noopener" title={`${e.framework}: ${e.title}`}
               className="text-lab-ink2 underline decoration-lab-border hover:text-lab-ink">{e.label}</a>
          </li>
        ))}
      </ul>
    </Field>
  );
}

function ChangeList({ title, items, kind, tone, guide }: {
  title: string; items: CheckRef[]; kind: "diamond" | "check" | "ring" | "dash"; tone: "danger" | "success" | "muted"; guide: Guide;
}) {
  if (!items.length) return null;
  return (
    <div>
      <div className="mb-1"><StateWord kind={kind} tone={tone}>{title} ({items.length})</StateWord></div>
      <ul className="ml-5 list-disc text-lab-ink2 space-y-0.5">
        {items.slice(0, 12).map((c) => <li key={c.finding + c.name}><span className="text-lab-ink">{guide.group(c.finding).title}</span> : {guide.check(c.name)}</li>)}
        {items.length > 12 && <li className="list-none text-lab-muted">+ {items.length - 12}</li>}
      </ul>
    </div>
  );
}

function Decider({ run, guide }: { run: RunDetail; guide: Guide }) {
  const { t, lang } = usePrefs();
  const posture = postureOf(run.failed, run.worst);
  const tone = POSTURE_TONE[posture];
  const open = run.limits.filter((m) => !m.held);
  const failed = bySeverity(guide, run.verdicts);
  // One line per family of control that failed, not one per check: a decision is taken on a risk.
  const risks = [...new Set(failed.map((v) => v.finding))];
  const changes = run.changes;
  const changed = changes ? changes.regressed.length + changes.fixed.length + changes.added.length + changes.removed.length : 0;
  return (
    <div className="space-y-4">
      <Panel title={t("decider.verdict")}>
        <div className={`flex items-center gap-2 text-2xl font-semibold ${TONE_TEXT[tone]}`}>
          <Mark kind={posture === "protected" ? "check" : posture === "watch" ? "triangle" : "diamond"} tone={tone} size={18} />
          {t(`posture.${posture}`)}
        </div>
        <p className="mt-1 text-lab-ink">{t(`posture.${posture}.text`)}</p>
        <p className="mt-2 text-lab-ink2">{t("decider.figures", { passed: run.passed, total: run.total, failed: run.failed, limits: open.length })}</p>
        <p className="mt-2 text-lab-muted">{t(run.campaign ? "posture.caveat.campaign" : "posture.caveat")}</p>
      </Panel>

      <Panel title={t("decider.priorities")}>
        {risks.length === 0 ? <p className="text-lab-ink2">{t("decider.priorities.none")}</p> : (
          <ol className="space-y-3">
            {risks.map((tag) => {
              const group = guide.group(tag);
              return (
                <li key={tag} className="border-l-2 border-lab-danger pl-3">
                  <div className="flex flex-wrap items-center gap-2"><span className="font-medium text-lab-ink">{group.title}</span><SeverityBadge severity={group.severity} /></div>
                  <p className="mt-0.5 text-lab-ink2"><span className="text-lab-muted">{t("decider.why")} : </span>{group.attack}</p>
                </li>
              );
            })}
          </ol>
        )}
        {open.length > 0 && (
          <div className="mt-3 pt-3 border-t border-lab-border">
            <div className="mb-1.5 text-xs text-lab-muted">{t("team.limits")}</div>
            <ul className="space-y-1.5">
            {open.map((m) => (
              <li key={m.finding + m.name} className="flex items-start gap-2">
                <span className="mt-1"><Mark kind="triangle" tone="warn" label={t("state.limit")} /></span>
                <span className="text-lab-ink2"><span className="text-lab-ink">{guide.group(m.finding).title}</span> : {guide.check(m.name)}</span>
              </li>
            ))}
            </ul>
          </div>
        )}
      </Panel>

      {run.campaign && run.campaign.capabilities.length > 0 && (
        <Panel title={t("decider.gains")} hint={t("decider.gains.hint")}>
          <ul className="space-y-2">
            {[...new Set(run.campaign.capabilities.map((c) => c.id))].map((id) => (
              <li key={id} className="flex items-start gap-2">
                <span className="mt-1"><Mark kind="diamond" tone="danger" /></span>
                <span><span className="text-lab-ink">{t(`capability.${id}` as MessageKey)}</span>
                  <span className="block text-xs text-lab-muted">
                    {t("decider.gains.by")} : {[...new Set(run.campaign!.capabilities.filter((c) => c.id === id).map((c) => guide.group(c.by).title))].join(", ")}
                  </span></span>
              </li>
            ))}
          </ul>
        </Panel>
      )}

      {run.campaign && run.campaign.chains.length > 0 && (
        <Panel title={t("chains.title")} hint={t("chains.hint")}>
          <ul className="space-y-3">
            {run.campaign.chains.map((chain) => (
              <li key={chain.id}>
                <div className="flex items-center gap-2">
                  <Mark kind={chain.open ? "diamond" : "ring"} tone={chain.open ? "danger" : "muted"} />
                  <span className="text-lab-ink">{t(`chain.${chain.id}` as MessageKey)}</span>
                  <span className="text-xs text-lab-muted">
                    · {chain.open ? t("chains.open") : t("chains.reached", { reached: chain.reached, of: chain.of })}
                  </span>
                </div>
                <ol className="mt-1 ml-6 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs">
                  {chain.links.map((link, i) => (
                    <li key={i} className="flex items-center gap-1.5">
                      {i > 0 && <span className="text-lab-muted">→</span>}
                      <span className={link.state === "reached" ? "text-lab-ink2" : "text-lab-muted"}>
                        {t(`capability.${link.cap}` as MessageKey)}
                      </span>
                      <StateWord kind={link.state === "reached" ? "diamond" : link.state === "held" ? "check" : "dot"}
                                 tone={link.state === "reached" ? "danger" : link.state === "held" ? "success" : "muted"}>
                        {t(`chain.link.${link.state}` as MessageKey)}
                      </StateWord>
                    </li>
                  ))}
                </ol>
                {chain.stoppedAt !== null && (
                  <div className="mt-0.5 ml-6 text-xs text-lab-muted">
                    {t(chain.links[chain.stoppedAt].state === "untested" ? "chains.stop.untested" : "chains.stop.held")}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </Panel>
      )}

      <Panel title={t("decider.changes")}>
        {!changes || !run.previous ? <p className="text-lab-muted">{t("decider.changes.none")}</p>
          : changed === 0 ? <p className="text-lab-ink2">{t("decider.changes.same", { date: dateTime(run.previous.at, lang) })}</p>
          : (
            <div className="space-y-3">
              <ChangeList title={t("decider.regressed")} items={changes.regressed} kind="diamond" tone="danger" guide={guide} />
              <ChangeList title={t("decider.fixed")} items={changes.fixed} kind="check" tone="success" guide={guide} />
              <ChangeList title={t("decider.added")} items={changes.added} kind="ring" tone="muted" guide={guide} />
              <ChangeList title={t("decider.removed")} items={changes.removed} kind="dash" tone="muted" guide={guide} />
            </div>
          )}
      </Panel>

      <Panel title={t("decider.risks")}><FamilyTable rows={byFamily(guide, run.verdicts, run.limits)} /></Panel>
    </div>
  );
}

/** What the campaign knew about the target, what it found, and what it played or left aside. */
function Context({ run, guide }: { run: RunDetail; guide: Guide }) {
  const { t, lang } = usePrefs();
  const stack = useStack();
  const campaign = run.campaign!;
  const label = (id: string) => { const tech = stack.technologies.find((item) => item.id === id); return tech ? said(tech.label, lang) : id; };
  const skipped = campaign.plan.filter((row) => row.state === "skipped");
  const reason = (text: string) => text.startsWith("needs:")
    ? t("campaign.plan.missing", { what: text.slice(6).split(",").map((need) => t(`need.${need}` as MessageKey)).join(", ") })
    : t(`reason.${text}` as MessageKey);
  return (
    <Panel title={t("context.title")}>
      <dl className="space-y-2">
        <Field label={t("context.declared")}>{campaign.stack.declared.map(label).join(", ") || t("common.none")}</Field>
        <Field label={t("context.discovered")}>
          {campaign.stack.discovered.length === 0 ? t("context.discovered.none") : (
            <><span className="text-lab-ink">{campaign.stack.discovered.map(label).join(", ")}</span>
              <span className="block text-xs text-lab-muted">{t("context.discovered.hint")}</span></>
          )}
        </Field>
        {campaign.facts.length > 0 && (
          <Field label={t("context.facts")}>
            <ul className="space-y-0.5">{campaign.facts.map((fact, index) => <li key={index}>{t(`fact.${fact.kind}` as MessageKey, { value: fact.value })}</li>)}</ul>
          </Field>
        )}
        <Field label={t("context.played")}>
          {t("context.played.text", { played: campaign.plan.length - skipped.length, skipped: skipped.length, requests: campaign.requests })}
        </Field>
        {skipped.length > 0 && (
          <Field label={t("context.skipped")}>
            <ul className="space-y-1">
              {skipped.map((row) => (
                <li key={row.check} className="flex items-start gap-2">
                  <span className="mt-1"><Mark kind="dash" tone="muted" /></span>
                  <span><span className="text-lab-ink">{guide.group(row.group).title}</span> : {reason(row.reason)}</span>
                </li>
              ))}
            </ul>
          </Field>
        )}
        {campaign.notes.length > 0 && (
          <Field label={t("context.notes")}>
            <ul className="space-y-0.5">{campaign.notes.map((note, index) => <li key={index}>{t(`note.${note.code}` as MessageKey, { about: note.about })}</li>)}</ul>
          </Field>
        )}
      </dl>
    </Panel>
  );
}

function Architect({ run, guide }: { run: RunDetail; guide: Guide }) {
  const { t } = usePrefs();
  const [onlyOpen, setOnlyOpen] = useState(false);
  const tags = [...new Set(run.verdicts.map((v) => v.finding))];
  return (
    <div className="space-y-4">
      {run.campaign && <Context run={run} guide={guide} />}
      <div className="flex border border-lab-border rounded overflow-hidden w-fit" role="group">
        {[false, true].map((value) => (
          <button key={String(value)} type="button" onClick={() => setOnlyOpen(value)} aria-pressed={onlyOpen === value}
                  className={`px-3 py-1.5 text-sm ${onlyOpen === value ? "bg-lab-ink text-lab-surface" : "text-lab-ink2 hover:bg-lab-bg"}`}>
            {t(value ? "architect.filter.failing" : "architect.filter.all")}
          </button>
        ))}
      </div>
      {guide.families.map((family) => {
        const groups = tags.filter((tag) => guide.group(tag).family === family)
          .map((tag) => ({ tag, group: guide.group(tag), checks: run.verdicts.filter((v) => v.finding === tag),
                           limits: run.limits.filter((m) => m.finding === tag) }))
          .filter((g) => !onlyOpen || g.checks.some((c) => !c.ok) || g.limits.some((m) => !m.held))
          .sort((a, b) => rank(b.group.severity) - rank(a.group.severity));
        if (!groups.length) return null;
        return (
          <section key={family}>
            <h2 className="mb-2 text-sm font-semibold text-lab-ink">{guide.family(family)}</h2>
            <div className="space-y-2">
              {groups.map(({ tag, group, checks, limits }) => {
                const held = checks.filter((c) => c.ok).length;
                const broken = held < checks.length;
                return (
                  <details key={tag} open={broken} className="bg-lab-surface border border-lab-border rounded-md">
                    <summary className="px-4 py-2.5 cursor-pointer flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="font-medium text-lab-ink">{group.title}</span>
                      <SeverityBadge severity={group.severity} />
                      <span className="ml-auto flex items-center gap-3">
                        {limits.some((m) => !m.held) && <StateWord kind="triangle" tone="warn">{t("state.limit")}</StateWord>}
                        <StateWord kind={broken ? "diamond" : "check"} tone={broken ? "danger" : "success"}>
                          {t("architect.held", { held, total: checks.length })}
                        </StateWord>
                      </span>
                    </summary>
                    <div className="px-4 pb-4 pt-1 border-t border-lab-border">
                      <dl className="space-y-2 mt-2">
                        <Field label={t("architect.attack")}>{group.attack}</Field>
                        <Field label={t("architect.control")}>{group.control}</Field>
                        <Field label={t("architect.checks")}>
                          <ul className="space-y-1">
                            {checks.map((c) => (
                              <li key={c.name} className="flex items-start gap-3">
                                <span className="w-16 shrink-0"><CheckState ok={c.ok} /></span>
                                <span className="text-lab-ink">{guide.check(c.name)}</span>
                              </li>
                            ))}
                          </ul>
                        </Field>
                        {limits.length > 0 && (
                          <Field label={t("architect.limits")}>
                            <ul className="space-y-1 mb-1.5">
                              {limits.map((m) => (
                                <li key={m.name} className="flex items-start gap-2">
                                  <span className="mt-1"><Mark kind={m.held ? "check" : "triangle"} tone={m.held ? "success" : "warn"} /></span>
                                  <span className="text-lab-ink">{guide.check(m.name)}<span className="text-lab-muted"> · {t(m.held ? "team.limit.stopped" : "team.limit.open")}</span></span>
                                </li>
                              ))}
                            </ul>
                            {group.limits}
                          </Field>
                        )}
                        <Field label={t("team.read")}><References guide={guide} tag={tag} /></Field>
                        <Frameworks guide={guide} tag={tag} />
                      </dl>
                    </div>
                  </details>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
}

function Team({ run, guide }: { run: RunDetail; guide: Guide }) {
  const { t } = usePrefs();
  const failed = bySeverity(guide, run.verdicts);
  const techs = run.campaign ? [...run.campaign.stack.declared, ...run.campaign.stack.discovered] : [];
  const evidence = run.campaign?.evidence ?? [];
  // The correction in the words of the products the target is made of.
  const forContext = (tag: string) => Object.entries(guide.group(tag).fixBy).filter(([tech]) => techs.includes(tech)).map(([, text]) => text);
  return (
    <div className="space-y-4">
      <Panel title={t("team.tofix")}>
        {failed.length === 0 ? <StateWord kind="check" tone="success">{t("team.tofix.none")}</StateWord> : (
          <ol className="space-y-5">
            {failed.map((v) => {
              const group = guide.group(v.finding);
              return (
                <li key={v.finding + v.name} className="border-l-2 border-lab-danger pl-4">
                  <div className="flex flex-wrap items-center gap-2 mb-2">
                    <span className="font-medium text-lab-ink">{group.title}</span>
                    <SeverityBadge severity={group.severity} />
                    <span className="w-full text-lab-ink2">{guide.check(v.name)}</span>
                  </div>
                  <dl className="space-y-2">
                    <Field label={t("team.observed")}><code className="font-mono text-xs break-all">{v.detail || t("team.observed.none")}</code></Field>
                    <Field label={t("team.why")}>{group.attack}</Field>
                    <Field label={t("team.control")}>{group.control}</Field>
                    <Field label={t("team.fix")}><span className="text-lab-ink">{group.fix}</span></Field>
                    {forContext(v.finding).length > 0 && (
                      <Field label={t("team.fix.context")}>
                        <ul className="space-y-1 text-lab-ink">{forContext(v.finding).map((text) => <li key={text}>{text}</li>)}</ul>
                      </Field>
                    )}
                    {run.campaign && <Field label={t("team.proof")}><Exchanges ids={v.evidence} evidence={evidence} /></Field>}
                    <Field label={t("team.read")}><References guide={guide} tag={v.finding} /></Field>
                    <Frameworks guide={guide} tag={v.finding} />
                  </dl>
                </li>
              );
            })}
          </ol>
        )}
      </Panel>

      <Panel title={t("team.limits")}>
        {run.limits.length === 0 ? <p className="text-lab-muted">{t("team.limits.none")}</p> : (
          <ol className="space-y-5">
            {run.limits.map((m) => {
              const group = guide.group(m.finding);
              return (
                <li key={m.finding + m.name} className={`border-l-2 pl-4 ${m.held ? "border-lab-success" : "border-lab-warn"}`}>
                  <div className="mb-2">
                    <span className="font-medium text-lab-ink">{group.title}</span>
                    <div className="text-lab-ink2">{guide.check(m.name)}</div>
                  </div>
                  <dl className="space-y-2">
                    <Field label={t("architect.result")}>{t(m.held ? "team.limit.stopped" : "team.limit.open")}</Field>
                    <Field label={t("team.observed")}><code className="font-mono text-xs break-all">{m.detail}</code></Field>
                    <Field label={t("team.fix")}><span className="text-lab-ink">{group.limits ?? group.fix}</span></Field>
                    {run.campaign && <Field label={t("team.proof")}><Exchanges ids={m.evidence} evidence={evidence} /></Field>}
                    <Field label={t("team.read")}><References guide={guide} tag={m.finding} /></Field>
                    <Frameworks guide={guide} tag={m.finding} />
                  </dl>
                </li>
              );
            })}
          </ol>
        )}
      </Panel>
    </div>
  );
}

export default function RunReport() {
  const { id } = useParams();
  const { t, lang, role, setRole } = usePrefs();
  const guide = useGuide();
  const { data: run, error, reload } = useData<RunDetail>(id ? `/api/runs/${id}` : null);
  const navigate = useNavigate();
  const [replaying, setReplaying] = useState(false);
  const [refused, setRefused] = useState(false);
  // Plays again the checks that failed in this campaign, on the same target, then shows the run in progress.
  const replay = async () => {
    if (!run?.target) return;
    setReplaying(true);
    setRefused(false);
    try {
      await post("/api/launch", { mode: "campaign", target: run.target.id, retestOf: run.id });
      navigate("/launch");
    } catch {
      setRefused(true);
      setReplaying(false);
    }
  };

  if (error === 404) return <Notice tone="warn">{t("run.notfound")}</Notice>;
  if (error !== null) return <Failed onRetry={reload} />;
  if (!run || !guide.ready) return <Loading />;

  return (
    <>
      <PageHeader title={t("run.title", { date: dateTime(run.at, lang) })}>
        {run.previous && <Link to={`/runs/${run.previous.id}`}><Button><ArrowLeft size={14} aria-hidden="true" />{t("run.previous")}</Button></Link>}
        {run.next && <Link to={`/runs/${run.next}`}><Button>{t("run.next")}<ArrowRight size={14} aria-hidden="true" /></Button></Link>}
        {run.campaign && run.target && run.failed > 0 && (
          <Button onClick={replay} disabled={replaying}><RotateCcw size={14} aria-hidden="true" />{t("run.retest")}</Button>
        )}
      </PageHeader>
      {refused && <Notice tone="warn">{t("run.retest.refused")}</Notice>}

      <dl className="mb-4 bg-lab-surface border border-lab-border rounded-md px-4 py-3 space-y-1.5">
        {run.campaign ? <>
          <Field label={t("draft.target")}><SubjectText run={run} /></Field>
          <Field label={t("context.layers")}>{run.campaign.layers.map((layer) => guide.layer(layer)).join(", ")}</Field>
          <Field label={t("draft.steering")}>{t(run.campaign.steering === "human" ? "steer.hitl" : run.campaign.steering === "llm" ? "steer.llm" : "steer.auto")}</Field>
          <Field label={t("context.duration")}>{duration(run.duration, lang)} · {t("context.requests", { n: run.campaign.requests })}</Field>
          {run.retestOf && run.previous && (
            <Field label={t("run.retest.label")}>
              <Link to={`/runs/${run.previous.id}`} className="underline decoration-lab-border">{t("run.retest.of", { date: dateTime(run.previous.at, lang) })}</Link>
            </Field>
          )}
        </> : <>
          <Field label={t("common.version")}><SubjectText run={run} /></Field>
          <Field label={t("common.detection")}>{t(run.mode === "enforce" ? "common.mode.enforce" : "common.mode.observe")}</Field>
          <Field label={t("common.duration")}>{duration(run.duration, lang)}</Field>
        </>}
      </dl>

      {run.campaign?.retest && (
        <Panel title={t("retest.title")} className="mb-4">
          <div className="space-y-3">
            <ChangeList title={t("retest.fixed")} items={run.campaign.retest.fixed} kind="check" tone="success" guide={guide} />
            <ChangeList title={t("retest.open")} items={run.campaign.retest.open} kind="diamond" tone="danger" guide={guide} />
            <ChangeList title={t("retest.notReplayed")} items={run.campaign.retest.notReplayed} kind="dash" tone="muted" guide={guide} />
          </div>
        </Panel>
      )}

      <div className="mb-4">
        <div className="mb-1.5 text-xs text-lab-muted">{t("run.role")}</div>
        <div className="grid md:grid-cols-3 gap-2" role="tablist">
          {ROLES.map((value) => (
            <button key={value} type="button" role="tab" aria-selected={role === value} onClick={() => setRole(value)}
                    className={`text-left px-3 py-2 border rounded-md ${role === value
                      ? "border-lab-ink bg-lab-surface" : "border-lab-border bg-transparent hover:bg-lab-surface"}`}>
              <div className={`font-medium ${role === value ? "text-lab-ink" : "text-lab-ink2"}`}>{t(`run.role.${value}` as MessageKey)}</div>
              <div className="text-xs text-lab-muted">{t(`run.role.${value}.hint` as MessageKey)}</div>
            </button>
          ))}
        </div>
      </div>

      <div role="tabpanel">
        {role === "decider" && <Decider run={run} guide={guide} />}
        {role === "architect" && <Architect run={run} guide={guide} />}
        {role === "team" && <Team run={run} guide={guide} />}
      </div>

      {run.campaign && <Trace run={run} guide={guide} />}
    </>
  );
}
