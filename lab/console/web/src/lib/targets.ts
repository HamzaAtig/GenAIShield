import { useCallback, useEffect, useState } from "react";
import { del, get, put } from "./api";

/** What a test runs against. Address fields are text with one entry per line. */
export interface Partner { name: string; url: string; allowed: boolean }
export interface Account { name: string; role: string; tenant: string; secretRef: string }
export interface Target {
  id: string;
  name: string;
  environment: string;
  description: string;
  appType: string;
  appUrls: string;
  apiBase: string;
  openapi: string;
  apiInclude: string;
  apiExclude: string;
  hosts: string;
  ports: string;
  adminEndpoints: string;
  /** Routes that answer on purpose, to catch who opens them. A campaign does not open them. */
  decoyPaths: string;
  /** What the identity checks need: who issues the tokens, the client of the application, where a login returns,
   *  and a route that only reads. */
  issuer: string;
  clientId: string;
  redirectUri: string;
  probePath: string;
  /** What the target is made of: ids of the closed lists. A layer left empty is to be discovered. */
  stack: string[];
  ranges: string;
  origin: string;
  partners: Partner[];
  accounts: Account[];
  window: string;
  maxRate: string;
  destructive: boolean;
  contact: string;
  authorized: boolean;
  authorizationRef: string;
}

export type Missing = "name" | "address" | "authorized";

export function emptyTarget(): Target {
  return {
    id: `t${Date.now().toString(36)}`, name: "", environment: "test", description: "", appType: "assistant", appUrls: "",
    apiBase: "", openapi: "", apiInclude: "", apiExclude: "", hosts: "", ports: "", adminEndpoints: "", decoyPaths: "", issuer: "", clientId: "", redirectUri: "", probePath: "", stack: [],
    ranges: "", origin: "inside", partners: [], accounts: [], window: "", maxRate: "5", destructive: false, contact: "",
    authorized: false, authorizationRef: "",
  };
}

export const lines = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean);

/** The addresses a test may send to: nothing else is in scope. */
export function addresses(target: Target): string[] {
  return [...lines(target.appUrls), ...lines(target.apiBase), ...lines(target.hosts), ...lines(target.issuer)];
}

/** What stops a target from being used. A target needs little: a name, one address, and the right to test it. */
export function missing(target: Target): Missing[] {
  const out: Missing[] = [];
  if (!target.name.trim()) out.push("name");
  if (addresses(target).length === 0) out.push("address");
  if (!target.authorized) out.push("authorized");
  return out;
}

/** The targets kept by the console server. */
export function useTargets() {
  const [targets, setTargets] = useState<Target[] | null>(null);
  const load = useCallback(() =>
    get<{ items: Target[] }>("/api/targets").then((found) => setTargets(found.items)).catch(() => setTargets([])), []);
  useEffect(() => { load(); }, [load]);
  const save = useCallback(async (target: Target) => {
    const saved = await put<Target>(`/api/targets/${target.id}`, target);
    await load();
    return saved;
  }, [load]);
  const remove = useCallback(async (id: string) => { await del(`/api/targets/${id}`); await load(); }, [load]);
  return { targets: targets ?? [], loaded: targets !== null, save, remove };
}
