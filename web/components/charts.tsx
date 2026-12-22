"use client";
// Charts in the HydraSentinel palette. Recharts for time series; a plain
// stacked bar for shares (easier to read than a donut, no library needed).
import { Bar, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const INK = "#171512", INK3 = "#635c50", LINE = "rgba(23,21,18,0.10)";
const axis = { stroke: LINE, tick: { fill: INK3, fontSize: 11, fontFamily: "JetBrains Mono, monospace" } };

export type ActivityPoint = { t: string; label: string; commands: number; logins: number };

/** Commands (bars) and login attempts (line) per bucket. Click a bar to drill in. */
export function ActivityChart({ data, height = 230, onPick }: {
  data: ActivityPoint[]; height?: number; onPick?: (p: ActivityPoint) => void;
}) {
  if (!data.some((d) => d.commands || d.logins)) return <div className="empty"><b>No activity in this window</b>Widen the window, or wait for the next attacker.</div>;
  return (
    <div style={{ width: "100%", height }} role="img"
      aria-label={`Commands and login attempts over time, ${data.reduce((a, d) => a + d.commands, 0)} commands in total`}>
      <ResponsiveContainer>
        <ComposedChart data={data} margin={{ top: 8, right: 6, left: -16, bottom: 0 }}
          onClick={(e) => { const i = e?.activeTooltipIndex; if (onPick && typeof i === "number" && data[i]) onPick(data[i]); }}>
          <CartesianGrid stroke={LINE} vertical={false} />
          <XAxis dataKey="label" {...axis} tickLine={false} minTickGap={36} />
          <YAxis yAxisId="c" {...axis} tickLine={false} allowDecimals={false} width={42} />
          <YAxis yAxisId="l" orientation="right" hide allowDecimals={false} />
          <Tooltip cursor={{ fill: "rgba(245,178,27,0.14)" }}
            contentStyle={{ border: `2px solid ${INK}`, borderRadius: 10, background: "#fffcf2", fontSize: 12, boxShadow: `3px 3px 0 ${INK}` }}
            labelStyle={{ fontWeight: 700, marginBottom: 2 }} labelFormatter={(_, p) => (p?.[0]?.payload as ActivityPoint | undefined)?.t ?? ""} />
          <Bar yAxisId="c" dataKey="commands" name="Commands" fill="#f5b21b" stroke={INK} strokeWidth={1} radius={[3, 3, 0, 0]}
            isAnimationActive={false} style={{ cursor: onPick ? "pointer" : undefined }} />
          <Line yAxisId="l" dataKey="logins" name="Login attempts" stroke={INK3} strokeWidth={1.25} strokeDasharray="4 3" dot={false} type="linear" isAnimationActive={false} />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}

/** One horizontal bar split into shares, with a legend underneath. */
export function ShareBar({ parts, unit = "" }: { parts: { label: string; n: number; color: string }[]; unit?: string }) {
  const total = parts.reduce((a, p) => a + p.n, 0);
  if (!total) return <div className="empty">Nothing yet.</div>;
  return (
    <div>
      <div style={{ display: "flex", height: 14, borderRadius: 999, overflow: "hidden", border: `1.5px solid ${INK}` }}
        role="img" aria-label={parts.map((p) => `${p.label} ${Math.round((p.n / total) * 100)}%`).join(", ")}>
        {parts.filter((p) => p.n).map((p) => (
          <span key={p.label} title={`${p.label}: ${p.n}${unit}`} style={{ width: `${(p.n / total) * 100}%`, background: p.color }} />
        ))}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "6px 16px", marginTop: 10, fontSize: "0.8125rem" }}>
        {parts.map((p) => (
          <span key={p.label} style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
            <span style={{ width: 10, height: 10, borderRadius: 3, background: p.color, border: `1px solid ${INK}` }} />
            {p.label}
            <b className="num">{Math.round((p.n / total) * 100)}%</b>
            <span className="muted num">{p.n.toLocaleString("en-US")}{unit}</span>
          </span>
        ))}
      </div>
    </div>
  );
}
