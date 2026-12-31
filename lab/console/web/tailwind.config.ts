import type { Config } from "tailwindcss";

// The colors are CSS variables written by src/lib/theme.ts: the theme changes without a reload.
// Same rule as AgentForge: the chrome is neutral, a color always means a state.
const token = (name: string) => `rgb(var(--lab-${name}) / <alpha-value>)`;

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        lab: {
          bg: token("bg"),
          surface: token("surface"),
          border: token("border"),
          idle: token("idle"),
          ink: token("ink"),
          ink2: token("ink2"),
          muted: token("muted"),
          success: token("success"),
          warn: token("warn"),
          danger: token("danger"),
          human: token("human"),
          "success-fill": token("successFill"),
          "warn-fill": token("warnFill"),
          "danger-fill": token("dangerFill"),
          "human-fill": token("humanFill"),
        },
      },
      // Tight radii: panels read as instruments, not floating cards.
      borderRadius: { sm: "2px", DEFAULT: "3px", md: "4px", lg: "4px", xl: "5px" },
      fontFamily: {
        sans: ["ui-sans-serif", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "Roboto", "Helvetica Neue", "Arial", "sans-serif"],
        mono: ["JetBrains Mono", "SF Mono", "ui-monospace", "Menlo", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
} satisfies Config;
