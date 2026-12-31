// Colors. One table per theme, written into CSS variables that Tailwind reads.
// The values are the "Clair" and "Graphite" themes of AgentForge: neutral chrome, and four colors
// that each mean a state. A state is never shown by its color alone: it has a shape and a word.
export type ThemeName = "light" | "dark";
export type ThemeChoice = ThemeName | "system";

export interface Palette {
  bg: string; surface: string; border: string; idle: string;
  ink: string; ink2: string; muted: string;
  success: string; warn: string; danger: string; human: string;
  successFill: string; warnFill: string; dangerFill: string; humanFill: string;
}

export const THEMES: Record<ThemeName, Palette> = {
  light: {
    bg: "#f4f4f2", surface: "#ffffff", border: "#d9dad6", idle: "#c4c6c2",
    ink: "#1b1c1f", ink2: "#45484e", muted: "#5e636c",
    success: "#2c7548", warn: "#94650c", danger: "#b5352d", human: "#2c5aa0",
    successFill: "#e5f0e9", warnFill: "#f5edda", dangerFill: "#f7e3e1", humanFill: "#e3eaf6",
  },
  dark: {
    bg: "#111214", surface: "#18191c", border: "#2a2c30", idle: "#3a3d42",
    ink: "#e9e9e6", ink2: "#b9bbbf", muted: "#8b9099",
    success: "#5fa877", warn: "#d4a03a", danger: "#e0605a", human: "#6f9fe0",
    successFill: "#18241c", warnFill: "#2a2316", dangerFill: "#2b1918", humanFill: "#172030",
  },
};

export function resolveTheme(choice: ThemeChoice): ThemeName {
  if (choice !== "system") return choice;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

const channels = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(" ");

export function applyTheme(choice: ThemeChoice): ThemeName {
  const name = resolveTheme(choice);
  const root = document.documentElement;
  for (const [key, hex] of Object.entries(THEMES[name])) root.style.setProperty(`--lab-${key}`, channels(hex));
  root.style.colorScheme = name;
  return name;
}
