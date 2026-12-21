"use client";
// Recharts in HydraSentinel's ink/amber style (hydrasentinel/theme.py theme_layout).
import {
  Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { COLORS } from "@/lib/format";

const axis = { stroke: COLORS.line, tick: { fill: COLORS.ink3, fontSize: 11, fontFamily: "var(--font-mono)" } };
const tooltip = {
  contentStyle: { border: `2px solid ${COLORS.ink}`, borderRadius: 10, background: COLORS.paper, fontSize: 12 },
  labelStyle: { fontWeight: 700 },
};

export function ActivityChart({ data, series, height = 240 }: {
  data: Record<string, string | number>[];
  series: { key: string; label: string; color: string }[];
  height?: number;
}) {
  if (!data.length) return <div className="empty">No activity in this window.</div>;
  return (
    <div style={{ width: "100%", height }} role="img" aria-label={`Chart of ${series.map((s) => s.label).join(" and ")} over time`}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
          <CartesianGrid stroke={COLORS.line} vertical={false} />
          <XAxis dataKey="t" {...axis} tickLine={false} minTickGap={28} />
          <YAxis {...axis} tickLine={false} allowDecimals={false} width={44} />
          <Tooltip {...tooltip} />
          {series.map((s) => (
            <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2}
              fill={s.color} fillOpacity={0.22} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Donut({ data, height = 200 }: { data: { name: string; value: number; color: string }[]; height?: number }) {
  const total = data.reduce((a, d) => a + d.value, 0);
  if (!total) return <div className="empty">No data yet.</div>;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
      <div style={{ width: height, height }} role="img" aria-label={data.map((d) => `${d.name} ${d.value}`).join(", ")}>
        <ResponsiveContainer>
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius="58%" outerRadius="92%" stroke={COLORS.ink}
              strokeWidth={2} isAnimationActive={false}>
              {data.map((d) => <Cell key={d.name} fill={d.color} />)}
            </Pie>
            <Tooltip {...tooltip} />
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div className="stack" style={{ gap: 6, fontSize: "0.82rem" }}>
        {data.map((d) => (
          <div key={d.name} style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ width: 11, height: 11, borderRadius: 3, background: d.color, border: `1.5px solid ${COLORS.ink}` }} />
            <span>{d.name}</span>
            <span className="mono muted">{Math.round((d.value / total) * 100)}% · {d.value.toLocaleString("en-US")}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
