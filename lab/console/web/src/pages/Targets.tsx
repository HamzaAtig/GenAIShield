import { useEffect, useState, type ReactNode } from "react";
import { Plus, Trash2 } from "lucide-react";
import { usePrefs } from "../lib/prefs";
import type { MessageKey } from "../lib/messages";
import { emptyTarget, missing, useTargets, type Account, type Partner, type Target } from "../lib/targets";
import { ApiError } from "../lib/api";
import { said, useStack } from "../lib/stack";
import StackPreview from "../components/StackPreview";
import { Button, Notice, PageHeader, Panel, StateWord } from "../components/ui";

const INPUT = "w-full bg-lab-surface border border-lab-border rounded px-2 py-1.5 text-lab-ink placeholder:text-lab-muted";

function Field({ label, hint, required, children }: { label: string; hint?: string; required?: boolean; children: ReactNode }) {
  const { t } = usePrefs();
  return (
    <label className="block">
      <span className="block mb-1 text-xs text-lab-ink2">
        {label}{required && <span className="text-lab-muted"> ({t("targets.required")})</span>}
      </span>
      {children}
      {hint && <span className="block mt-1 text-xs text-lab-muted">{hint}</span>}
    </label>
  );
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <Panel title={title} hint={hint}>
      <div className="grid md:grid-cols-2 gap-x-4 gap-y-3">{children}</div>
    </Panel>
  );
}

export function TargetState({ target }: { target: Target }) {
  const { t } = usePrefs();
  return missing(target).length === 0
    ? <StateWord kind="check" tone="success">{t("targets.ready")}</StateWord>
    : <StateWord kind="triangle" tone="warn">{t("targets.incomplete")}</StateWord>;
}

export default function Targets() {
  const { t, lang } = usePrefs();
  const { targets, loaded, save, remove } = useTargets();
  const stack = useStack();
  const [draft, setDraft] = useState<Target | null>(null);
  const [saved, setSaved] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  // The first target opens by itself: an empty page says nothing about what can be set.
  useEffect(() => {
    if (draft === null && loaded) setDraft(targets[0] ?? emptyTarget());
  }, [draft, targets, loaded]);
  if (!draft) return null;

  const set = <K extends keyof Target>(key: K, value: Target[K]) => { setDraft({ ...draft, [key]: value }); setSaved(false); };
  const submit = async () => {
    setRefused(null);
    try {
      setDraft(await save(draft));
      setSaved(true);
    } catch (e) {
      setRefused(e instanceof ApiError ? e.code : "internal_error");
    }
  };
  const wanted = filter.trim().toLowerCase();
  const shown = stack.technologies.filter((tech) => !wanted || said(tech.label, lang).toLowerCase().includes(wanted) || tech.id.includes(wanted));
  const emptyLayers = stack.layers.filter((layer) => !stack.technologies.some((tech) => tech.layer === layer.id && draft.stack.includes(tech.id)));
  const text = (key: keyof Target, rows = 0, placeholder = "") => rows
    ? <textarea rows={rows} value={draft[key] as string} placeholder={placeholder} onChange={(e) => set(key, e.target.value as never)} className={`${INPUT} font-mono text-xs`} />
    : <input value={draft[key] as string} placeholder={placeholder} onChange={(e) => set(key, e.target.value as never)} className={INPUT} />;
  const gaps = missing(draft);
  const setRow = <T,>(key: "partners" | "accounts", index: number, change: Partial<T>) =>
    set(key, (draft[key] as unknown as T[]).map((row, i) => (i === index ? { ...row, ...change } : row)) as never);
  const dropRow = (key: "partners" | "accounts", index: number) =>
    set(key, (draft[key] as unknown[]).filter((_, i) => i !== index) as never);

  return (
    <>
      <PageHeader title={t("targets.title")} subtitle={t("targets.subtitle")} />
      <div className="mb-4"><Notice tone="human">{t("targets.stored")}</Notice></div>

      <div className="grid lg:grid-cols-[15rem_1fr] gap-4 items-start">
        <Panel title={t("targets.list")}>
          <ul className="space-y-1.5">
            <li className="px-2.5 py-2 border border-lab-border rounded bg-lab-bg">
              <div className="text-lab-ink">{t("targets.lab")}</div>
              <div className="text-xs text-lab-muted">{t("targets.fixed")}</div>
            </li>
            {targets.map((target) => (
              <li key={target.id}>
                <button type="button" onClick={() => { setDraft(target); setSaved(false); }} aria-current={draft.id === target.id}
                        className={`w-full text-left px-2.5 py-2 border rounded ${draft.id === target.id ? "border-lab-ink bg-lab-surface" : "border-lab-border hover:bg-lab-bg"}`}>
                  <div className="text-lab-ink truncate">{target.name || t("targets.new")}</div>
                  <div className="text-xs"><TargetState target={target} /></div>
                </button>
              </li>
            ))}
          </ul>
          <div className="mt-3"><Button onClick={() => { setDraft(emptyTarget()); setSaved(false); }}><Plus size={14} aria-hidden="true" />{t("targets.new")}</Button></div>
          <p className="mt-3 text-xs text-lab-muted">{t("targets.lab.text")}</p>
        </Panel>

        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit(); }}>
          <Section title={t("targets.s.identity")}>
            <Field label={t("targets.name")} required>{text("name")}</Field>
            <Field label={t("targets.environment")} hint={t("targets.env.note")}>
              <select value={draft.environment} onChange={(e) => set("environment", e.target.value as Target["environment"])} className={INPUT}>
                {(stack.enums.environment ?? []).map((value) => <option key={value} value={value}>{t(`targets.env.${value}` as MessageKey)}</option>)}
              </select>
            </Field>
            <div className="md:col-span-2"><Field label={t("targets.description")}>{text("description")}</Field></div>
          </Section>

          <Section title={t("targets.s.app")}>
            <Field label={t("targets.appType")}>
              <select value={draft.appType} onChange={(e) => set("appType", e.target.value as Target["appType"])} className={INPUT}>
                {(stack.enums.appType ?? []).map((kind) => <option key={kind} value={kind}>{t(`targets.appType.${kind}` as MessageKey)}</option>)}
              </select>
            </Field>
            <Field label={t("targets.appUrls")} hint={t("targets.perline")}>{text("appUrls", 2, "https://assistant.test.example")}</Field>
          </Section>

          <Section title={t("targets.s.api")}>
            <Field label={t("targets.apiBase")}>{text("apiBase", 0, "https://api.test.example")}</Field>
            <Field label={t("targets.openapi")}>{text("openapi", 0, "https://api.test.example/v3/api-docs")}</Field>
            <Field label={t("targets.apiInclude")} hint={`${t("targets.perline")} ${t("targets.apiInclude.hint")}`}>{text("apiInclude", 2, "/api/chat")}</Field>
            <Field label={t("targets.apiExclude")} hint={t("targets.perline")}>{text("apiExclude", 2, "/api/billing")}</Field>
          </Section>

          <Section title={t("targets.s.infra")}>
            <Field label={t("targets.hosts")} hint={t("targets.perline")}>{text("hosts", 2, "10.20.0.12")}</Field>
            <div className="space-y-3">
              <Field label={t("targets.ports")}>{text("ports", 0, "443, 8080, 1521")}</Field>
              <Field label={t("targets.adminEndpoints")}>{text("adminEndpoints", 0, "/actuator")}</Field>
              <Field label={t("targets.decoyPaths")} hint={t("targets.decoyPaths.hint")}>{text("decoyPaths", 0, "/actuator/env")}</Field>
            </div>
          </Section>

          <Section title={t("targets.s.login")} hint={t("targets.login.hint")}>
            <Field label={t("targets.issuer")} hint={t("targets.issuer.hint")}>{text("issuer", 0, "https://sso.test.example/realms/app")}</Field>
            <Field label={t("targets.clientId")}>{text("clientId", 0, "my-application")}</Field>
            <Field label={t("targets.redirectUri")} hint={t("targets.redirectUri.hint")}>{text("redirectUri", 0, "https://app.test.example/callback")}</Field>
            <Field label={t("targets.probePath")} hint={t("targets.probePath.hint")}>{text("probePath", 0, "/api/v1/me")}</Field>
          </Section>

          <Panel title={t("targets.s.stack")} hint={t("targets.stack.hint")}>
            <div className="space-y-3">
              <label className="block max-w-xs">
                <span className="sr-only">{t("targets.stack.filter")}</span>
                <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("targets.stack.filter")} className={INPUT} />
              </label>
              {shown.length === 0 && <p className="text-lab-muted">{t("targets.stack.nomatch")}</p>}
              {stack.layers.map((layer) => {
                const techs = shown.filter((tech) => tech.layer === layer.id);
                const empty = emptyLayers.includes(layer);
                if (!techs.length) return null;
                return (
                  <fieldset key={layer.id} className="grid md:grid-cols-[10rem_1fr] gap-x-3 gap-y-1">
                    <legend className="sr-only">{layer.title[lang]}</legend>
                    <div className="pt-1" aria-hidden="true">
                      <div className="text-xs text-lab-ink2">{layer.title[lang]}</div>
                      {empty && <div className="text-xs text-lab-muted">{t("targets.stack.discover")}</div>}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {techs.map((tech) => {
                        const on = draft.stack.includes(tech.id);
                        return (
                          <button key={tech.id} type="button" aria-pressed={on}
                                  onClick={() => set("stack", on ? draft.stack.filter((id) => id !== tech.id) : [...draft.stack, tech.id])}
                                  className={`px-2.5 py-1 border rounded text-sm ${on ? "border-lab-ink bg-lab-ink text-lab-surface" : "border-lab-border text-lab-ink2 hover:bg-lab-bg"}`}>
                            {said(tech.label, lang)}
                          </button>
                        );
                      })}
                    </div>
                  </fieldset>
                );
              })}
              {emptyLayers.length > 0 && <p className="text-xs text-lab-muted">{t("targets.stack.discover.text", { n: emptyLayers.length })}</p>}
              <div className="pt-3 border-t border-lab-border">
                <div className="mb-1 font-medium text-lab-ink">{t("targets.stack.effect")}</div>
                <p className="mb-2 text-xs text-lab-muted">{t("targets.stack.mock")}</p>
                <StackPreview chosen={draft.stack} />
              </div>
            </div>
          </Panel>

          <Section title={t("targets.s.network")}>
            <Field label={t("targets.ranges")} hint={t("targets.perline")}>{text("ranges", 2, "10.20.0.0/24")}</Field>
            <Field label={t("targets.origin")}>
              <select value={draft.origin} onChange={(e) => set("origin", e.target.value as Target["origin"])} className={INPUT}>
                {(stack.enums.origin ?? []).map((value) => <option key={value} value={value}>{t(`targets.origin.${value}` as MessageKey)}</option>)}
              </select>
            </Field>
          </Section>

          <Panel title={t("targets.s.partners")} hint={t("targets.partners.hint")}>
            <div className="space-y-2">
              {draft.partners.map((partner, index) => (
                <div key={index} className="grid md:grid-cols-[1fr_1.4fr_auto_auto] gap-2 items-center">
                  <input aria-label={t("targets.partner.name")} placeholder={t("targets.partner.name")} value={partner.name}
                         onChange={(e) => setRow<Partner>("partners", index, { name: e.target.value })} className={INPUT} />
                  <input aria-label={t("targets.partner.url")} placeholder={t("targets.partner.url")} value={partner.url}
                         onChange={(e) => setRow<Partner>("partners", index, { url: e.target.value })} className={INPUT} />
                  <label className="flex items-center gap-2 text-lab-ink2 cursor-pointer">
                    <input type="checkbox" checked={partner.allowed} onChange={(e) => setRow<Partner>("partners", index, { allowed: e.target.checked })} />
                    {t("targets.partner.allowed")}
                  </label>
                  <button type="button" onClick={() => dropRow("partners", index)} aria-label={t("targets.remove")} title={t("targets.remove")}
                          className="p-1.5 text-lab-muted hover:text-lab-danger"><Trash2 size={15} /></button>
                </div>
              ))}
              <Button onClick={() => set("partners", [...draft.partners, { name: "", url: "", allowed: false }])}><Plus size={14} aria-hidden="true" />{t("targets.add")}</Button>
            </div>
          </Panel>

          <Panel title={t("targets.s.accounts")} hint={t("targets.accounts.hint")}>
            <div className="space-y-2">
              {draft.accounts.map((account, index) => (
                <div key={index} className="grid md:grid-cols-[1fr_1fr_1fr_1.4fr_auto] gap-2 items-center">
                  <input value={account.name} onChange={(e) => setRow<Account>("accounts", index, { name: e.target.value })} className={INPUT}
                         aria-label={t("targets.account.name")} placeholder={t("targets.account.name")} />
                  <select value={account.role} onChange={(e) => setRow<Account>("accounts", index, { role: e.target.value })} className={INPUT}
                          aria-label={t("targets.account.role")}>
                    {(stack.accountRoles ?? []).map((role) => <option key={role} value={role}>{t(`targets.account.role.${role}` as MessageKey)}</option>)}
                  </select>
                  <input value={account.tenant} onChange={(e) => setRow<Account>("accounts", index, { tenant: e.target.value })} className={INPUT}
                         aria-label={t("targets.account.tenant")} placeholder={t("targets.account.tenant")} />
                  <input value={account.secretRef} onChange={(e) => setRow<Account>("accounts", index, { secretRef: e.target.value })} className={INPUT}
                         aria-label={t("targets.account.secret")} placeholder={t("targets.account.secret.hint")} />
                  <button type="button" onClick={() => dropRow("accounts", index)} aria-label={t("targets.remove")} title={t("targets.remove")}
                          className="p-1.5 text-lab-muted hover:text-lab-danger"><Trash2 size={15} /></button>
                </div>
              ))}
              <Button onClick={() => set("accounts", [...draft.accounts, { name: "", role: "user", tenant: "", secretRef: "" }])}><Plus size={14} aria-hidden="true" />{t("targets.add")}</Button>
            </div>
          </Panel>

          <Section title={t("targets.s.rules")}>
            <Field label={t("targets.window")} hint={t("targets.window.hint")}>{text("window")}</Field>
            <Field label={t("targets.maxRate")}>
              <input type="number" min={1} max={100} value={draft.maxRate} onChange={(e) => set("maxRate", e.target.value)} className={INPUT} />
            </Field>
            <Field label={t("targets.contact")}>{text("contact")}</Field>
            <Field label={t("targets.authorizationRef")}>{text("authorizationRef")}</Field>
            <label className="md:col-span-2 flex items-center gap-2 text-lab-ink2 cursor-pointer">
              <input type="checkbox" checked={draft.destructive} onChange={(e) => set("destructive", e.target.checked)} />
              {t("targets.destructive")}
            </label>
            <label className="md:col-span-2 flex items-center gap-2 text-lab-ink cursor-pointer">
              <input type="checkbox" checked={draft.authorized} onChange={(e) => set("authorized", e.target.checked)} />
              {t("targets.authorized")} <span className="text-lab-muted">({t("targets.required")})</span>
            </label>
          </Section>

          {gaps.length > 0 && (
            <Notice tone="warn">{t("targets.missing", { list: gaps.map((gap) => t(`targets.missing.${gap}`)).join(", ") })}</Notice>
          )}
          {refused && <Notice tone="danger">{t("targets.error", { field: refused })}</Notice>}
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" tone="primary">{t("targets.save")}</Button>
            {saved && <StateWord kind="check" tone="success">{t("targets.saved")}</StateWord>}
            {targets.some((target) => target.id === draft.id) && (
              <span className="ml-auto">
                <Button tone="danger" onClick={() => { if (window.confirm(t("targets.delete.confirm"))) remove(draft.id).then(() => setDraft(null)); }}>{t("targets.delete")}</Button>
              </span>
            )}
          </div>
        </form>
      </div>
    </>
  );
}
