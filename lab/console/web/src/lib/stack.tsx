import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { get } from "./api";
import type { Lang } from "./types";

// The closed lists that describe a target (lab/console/stack.json), as the server gives them.
// The server refuses any value outside them: the pages and a test read the same words.

type Text = Record<Lang, string>;
export interface Tech { id: string; label: string | Text; layer: string; adds: Text }
export interface Combo { id: string; needs: string[][]; title: Text; why: Text }
export interface Stack {
  enums: Record<string, string[]>;
  accountRoles?: string[];
  layers: { id: string; title: Text }[];
  technologies: Tech[];
  combos: Combo[];
}

export const EMPTY: Stack = { enums: {}, layers: [], technologies: [], combos: [] };
const Context = createContext<Stack>(EMPTY);

export function StackProvider({ children }: { children: ReactNode }) {
  const [stack, setStack] = useState<Stack>(EMPTY);
  useEffect(() => {
    get<Stack>("/api/stack").then(setStack).catch(() => undefined);
  }, []);
  return <Context.Provider value={stack}>{children}</Context.Provider>;
}

export const useStack = () => useContext(Context);
export const said = (text: string | Text, lang: Lang) => (typeof text === "string" ? text : text[lang]);

export function techsOf(stack: Stack, chosen: string[]): Tech[] {
  return stack.technologies.filter((tech) => chosen.includes(tech.id));
}

/** The chains a set of technologies makes possible: one technology of each group must be there. */
export function combosOf(stack: Stack, chosen: string[]): Combo[] {
  return stack.combos.filter((combo) => combo.needs.every((group) => group.some((id) => chosen.includes(id))));
}
