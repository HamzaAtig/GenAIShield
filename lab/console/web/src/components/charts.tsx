import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { usePrefs } from "../lib/prefs";
import { THEMES } from "../lib/theme";
import { dateTime, dayShort } from "../lib/format";
import type { RunSummary } from "../lib/types";

// One measure per chart, one axis each. The failed checks wear the color of a failure, and the
// chart says so in its title. The count of checks is no state: it is drawn in ink.

function Tip({ active, payload, unit }: { active?: boolean; payload?: { payload: RunSummary & { value: number } }[]; unit: string }) {
  const { lang } = usePrefs();
  if (!active || !payload?.length) return null;
  const run = payload[0].payload;
  return (
    <div className="bg-lab-surface border border-lab-border rounded px-2.5 py-1.5 text-xs shadow-sm">
      <div className="text-lab-muted">{dateTime(run.at, lang)}</div>
      <div className="text-lab-ink"><span className="font-semibold tabular-nums">{run.value}</span> {unit}</div>
      {run.version.subject && <div className="text-lab-muted max-w-[18rem] truncate">{run.version.subject}</div>}
    </div>
  );
}

function useAxis() {
  const { shown, lang } = usePrefs();
  const palette = THEMES[shown];
  return {
    palette,
    x: { dataKey: "at", tickFormatter: (at: string) => dayShort(at, lang), tick: { fill: palette.muted, fontSize: 11 },
         axisLine: { stroke: palette.border }, tickLine: false, minTickGap: 28 },
    y: { tick: { fill: palette.muted, fontSize: 11 }, axisLine: false, tickLine: false, allowDecimals: false, width: 34 },
    grid: { stroke: palette.border, strokeDasharray: "0", vertical: false },
  };
}

export function FailuresChart({ runs }: { runs: RunSummary[] }) {
  const { t } = usePrefs();
  const { palette, x, y, grid } = useAxis();
  const data = runs.map((run) => ({ ...run, value: run.failed }));
  return (
    <ResponsiveContainer width="100%" height={180}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barCategoryGap="30%">
        <CartesianGrid {...grid} />
        <XAxis {...x} />
        <YAxis {...y} domain={[0, (max: number) => Math.max(4, max)]} />
        <Tooltip cursor={{ fill: palette.border, opacity: 0.4 }} content={<Tip unit={t("overview.chart.failed")} />} />
        <Bar dataKey="value" fill={palette.danger} radius={[4, 4, 0, 0]} maxBarSize={22} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function ChecksChart({ runs }: { runs: RunSummary[] }) {
  const { t } = usePrefs();
  const { palette, x, y, grid } = useAxis();
  const data = runs.map((run) => ({ ...run, value: run.total }));
  return (
    <ResponsiveContainer width="100%" height={180}>
      <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
        <CartesianGrid {...grid} />
        <XAxis {...x} />
        <YAxis {...y} domain={[0, (max: number) => Math.ceil((max * 1.1) / 10) * 10]} />
        <Tooltip cursor={{ stroke: palette.muted, strokeWidth: 1 }} content={<Tip unit={t("overview.chart.checks")} />} />
        <Line type="monotone" dataKey="value" stroke={palette.ink2} strokeWidth={2} isAnimationActive={false}
              dot={{ r: 4, fill: palette.ink2, stroke: palette.surface, strokeWidth: 2 }}
              activeDot={{ r: 5, fill: palette.ink, stroke: palette.surface, strokeWidth: 2 }} />
      </LineChart>
    </ResponsiveContainer>
  );
}
