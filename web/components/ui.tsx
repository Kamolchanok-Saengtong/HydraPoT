"use client";
// Small building blocks shared by every page.
import type { UseQueryResult } from "@tanstack/react-query";
import { useSince } from "@/app/providers";
import { agentColor, agentLabel, FI_COLOR, FI_LABEL, tacticColor } from "@/lib/format";
import type { Since } from "@/lib/types";

export function PageHead({ title, sub, children }: { title: string; sub?: string; children?: React.ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1 className="page-title">{title}</h1>
        {sub && <div className="page-sub">{sub}</div>}
      </div>
      <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>{children}</div>
    </div>
  );
}

const WINDOWS: [Since, string][] = [["15m", "15m"], ["1h", "1h"], ["24h", "24h"], ["7d", "7d"], ["all", "All"]];

export function WindowPicker() {
  const { since, setSince } = useSince();
  return (
    <div className="seg" role="group" aria-label="Time window">
      {WINDOWS.map(([value, label]) => (
        <button key={value} aria-pressed={since === value} onClick={() => setSince(value)}>
          {label}
        </button>
      ))}
    </div>
  );
}

export function Metric({ label, value, sub, tone }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: "good" | "alarm" }) {
  return (
    <div className={`metric${tone ? ` ${tone}` : ""}`}>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      {sub != null && <div className="metric-sub">{sub}</div>}
    </div>
  );
}

export function Panel({ title, note, children, className }: { title: string; note?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={`panel${className ? ` ${className}` : ""}`}>
      <div className="panel-head">
        <h2 className="panel-title">{title}</h2>
        {note != null && <span className="panel-note">{note}</span>}
      </div>
      {children}
    </section>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** Loading / error / content for one query, so no page forgets a state. */
export function Loaded<T>({ q, children, empty, isEmpty }: {
  q: UseQueryResult<T>;
  children: (data: T) => React.ReactNode;
  empty?: React.ReactNode;
  isEmpty?: (data: T) => boolean;
}) {
  if (q.isPending) return <div className="empty" aria-busy="true">Loading…</div>;
  if (q.isError) return <div className="empty error">Could not load: {q.error.message}</div>;
  if (isEmpty?.(q.data)) return <div className="empty">{empty ?? "Nothing in this window."}</div>;
  return <>{children(q.data)}</>;
}

export function Severity({ value }: { value?: string | null }) {
  if (!value) return <span className="sev sev-unrated">UNRATED</span>;
  return <span className={`sev sev-${value.toLowerCase()}`}>{value.toUpperCase()}</span>;
}

export function Fi({ score }: { score?: number | null }) {
  if (score == null) return <span className="muted">—</span>;
  return (
    <span className="fi" style={{ background: FI_COLOR[score] ?? "transparent" }} title={`FI ${score}: ${FI_LABEL[score] ?? ""}`}>
      {score}
    </span>
  );
}

export function Agent({ name }: { name?: string | null }) {
  return (
    <span className="agent">
      <i style={{ background: agentColor(name) }} />
      {agentLabel(name)}
    </span>
  );
}

export function Tactic({ name }: { name: string }) {
  return <span className="tactic" style={{ background: tacticColor(name) }}>{name}</span>;
}

/** Horizontal bar list: label, bar, count. */
export function Bars({ rows, color, limit = 8, onPick }: {
  rows: { label: string; n: number; color?: string; key?: string }[];
  color?: string;
  limit?: number;
  onPick?: (key: string) => void;
}) {
  const top = rows.slice(0, limit);
  const max = Math.max(1, ...top.map((r) => r.n));
  if (!top.length) return <Empty>No data yet.</Empty>;
  return (
    <div className="bars">
      {top.map((r) => (
        <div
          key={r.key ?? r.label}
          className="bar-row"
          style={onPick ? { cursor: "pointer" } : undefined}
          onClick={onPick ? () => onPick(r.key ?? r.label) : undefined}
        >
          <div>
            <div className="bar-label"><span title={r.label}>{r.label}</span></div>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${(r.n / max) * 100}%`, background: r.color ?? color ?? "var(--y-400)" }} />
            </div>
          </div>
          <div className="bar-n">{r.n.toLocaleString("en-US")}</div>
        </div>
      ))}
    </div>
  );
}

export function Sheet({ onClose, children, label }: { onClose: () => void; children: React.ReactNode; label: string }) {
  return (
    <>
      <div className="sheet-backdrop" onClick={onClose} />
      <aside className="sheet" role="dialog" aria-label={label}
        onKeyDown={(e) => e.key === "Escape" && onClose()} tabIndex={-1}
        ref={(el) => el?.focus()}>
        <button className="btn btn-ghost sheet-close" onClick={onClose} aria-label="Close">✕</button>
        {children}
      </aside>
    </>
  );
}

export function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="fact">
      <div className="fact-l">{label}</div>
      <div className="fact-v">{children}</div>
    </div>
  );
}
