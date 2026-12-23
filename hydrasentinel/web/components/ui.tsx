"use client";
// Building blocks shared by every page. Class names live in app/globals.css.
import type { UseQueryResult } from "@tanstack/react-query";
import { useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useSince } from "@/app/providers";
import { agentColor, agentLabel, FI_LABEL, tacticColor } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Since } from "@/lib/types";

export function PageHead({ title, sub, children }: { title: string; sub?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <p>{sub}</p>}
      </div>
      <div className="page-actions">{children}</div>
    </header>
  );
}

const WINDOWS: [Since, string][] = [["15m", "15m"], ["1h", "1h"], ["24h", "24h"], ["7d", "7d"], ["all", "All"]];

export function WindowPicker() {
  const { since, setSince } = useSince();
  return (
    <div className="seg" role="group" aria-label="Time window">
      {WINDOWS.map(([value, label]) => (
        <button key={value} aria-pressed={since === value} onClick={() => setSince(value)}>{label}</button>
      ))}
    </div>
  );
}

/** Re-renders every `ms` so relative times ("12s ago") stay true. */
export function useNow(ms = 5000) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

function sinceText(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

/** Answers "is this live?": connection state plus when this page's data last arrived. */
export function Fresh({ at }: { at?: number }) {
  const { state, paused } = useLive();
  const now = useNow(5000);
  const cls = state !== "live" ? "down" : paused ? "paused" : "live";
  const label = state !== "live" ? "Reconnecting" : paused ? "Paused" : "Live";
  return (
    <span className={`fresh ${cls}`} role="status" title={paused ? "Auto-refresh is off (sidebar)" : undefined}>
      <i />{label}{at ? <span className="muted">· updated {sinceText(now - at)}</span> : null}
    </span>
  );
}

export function Stat({ label, value, sub, tone, href, onClick }: {
  label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: "good" | "alarm";
  href?: string; onClick?: () => void;
}) {
  const body = (
    <>
      <span className="stat-l">{label}</span>
      <span className={`stat-v${tone ? ` ${tone}` : ""}`}>{value}</span>
      {sub != null && <span className="stat-s">{sub}</span>}
    </>
  );
  if (href) return <Link className="stat" href={href}>{body}</Link>;
  if (onClick) return <button className="stat" onClick={onClick}>{body}</button>;
  return <div className="stat">{body}</div>;
}

export function Panel({ title, aside, children, className, id, dot }: {
  title: React.ReactNode; aside?: React.ReactNode; children: React.ReactNode; className?: string; id?: string;
  /** The colour this panel's data is drawn in, so the title doubles as its key. */
  dot?: string;
}) {
  return (
    <section className={`panel${className ? ` ${className}` : ""}`} id={id}>
      <div className="panel-head">
        <h2>{dot && <i className="ph-dot" style={{ background: dot }} aria-hidden />}{title}</h2>
        {aside != null && <span className="aside">{aside}</span>}
      </div>
      {children}
    </section>
  );
}

export function Empty({ title, children }: { title?: string; children?: React.ReactNode }) {
  return <div className="empty">{title && <b>{title}</b>}{children}</div>;
}

export function Skeleton({ h = 120 }: { h?: number }) {
  return <div className="skel" style={{ height: h }} aria-busy="true" aria-label="Loading" />;
}

/** Loading / error / content for one query, so no page forgets a state. */
export function Loaded<T>({ q, children, empty, isEmpty, h }: {
  q: UseQueryResult<T>;
  children: (data: T) => React.ReactNode;
  empty?: React.ReactNode;
  isEmpty?: (data: T) => boolean;
  h?: number;
}) {
  if (q.isPending) return <Skeleton h={h} />;
  if (q.isError && q.data === undefined) return <div className="error-box">Could not load this: {q.error.message}</div>;
  if (q.data !== undefined && isEmpty?.(q.data)) return <>{empty ?? <Empty>Nothing in this window.</Empty>}</>;
  return <>{children(q.data as T)}</>;
}

/** When a query's data last changed, for the freshness pill. */
export function useUpdatedAt(q: UseQueryResult<unknown>) {
  return q.dataUpdatedAt || undefined;
}

export function Severity({ value }: { value?: string | null }) {
  const v = (value || "unrated").toLowerCase();
  return <span className={`sev sev-${v}`}>{v}</span>;
}

export function StateTag({ state }: { state?: string | null }) {
  const s = state === "new" ? "open" : state || "open";
  return <span className={`state-tag ${s}`}>{s === "acknowledged" ? "acknowledged" : s}</span>;
}

export function Fi({ score }: { score?: number | null }) {
  if (score == null) return <span className="muted">—</span>;
  const tone = score >= 4 ? "critical" : score >= 3 ? "high" : score >= 1 ? "medium" : "info";
  return <span className={`sev sev-${tone}`} title={FI_LABEL[score] ?? ""}>FI {score}</span>;
}

export function Agent({ name }: { name?: string | null }) {
  return <span className="agent" style={{ "--c": agentColor(name) } as React.CSSProperties}>{agentLabel(name)}</span>;
}

/** Ink or white, whichever reads on `hex` (WCAG relative luminance). */
export function textOn(hex: string): string {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex);
  if (!m) return "#fff";
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(m[1].slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  const L = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return (L + 0.05) / 0.05 > 1.05 / (L + 0.05) ? "#171512" : "#fff";
}

export function Tactic({ name, onClick }: { name: string; onClick?: () => void }) {
  const bg = tacticColor(name);
  const style = { background: bg, color: textOn(bg) };
  return onClick
    ? <button className="chip tactic" style={style} onClick={onClick}>{name}</button>
    : <span className="chip tactic" style={style}>{name}</span>;
}

export type BarRow = { label: string; n: number; color?: string; key?: string; title?: string };

/** Horizontal bar list: label, bar, count. With onPick every row opens its evidence. */
export function Bars({ rows, limit = 8, onPick, wide, mono }: {
  rows: BarRow[]; limit?: number; onPick?: (key: string) => void; wide?: boolean; mono?: boolean;
}) {
  const top = rows.slice(0, limit);
  const max = Math.max(1, ...top.map((r) => r.n));
  if (!top.length) return <Empty>Nothing yet in this window.</Empty>;
  return (
    <div className={`bars${wide ? " bars-wide" : ""}`}>
      {top.map((r) => {
        const inner = (
          <>
            <span className={`bar-l${mono ? " mono" : ""}`} title={r.title ?? r.label}>{r.label}</span>
            <span className="bar-track"><span className="bar-fill" style={{ display: "block", width: `${(r.n / max) * 100}%`, background: r.color }} /></span>
            <span className="bar-n">{r.n.toLocaleString("en-US")}</span>
          </>
        );
        return onPick
          ? <button key={r.key ?? r.label} className="bar" onClick={() => onPick(r.key ?? r.label)}>{inner}</button>
          : <div key={r.key ?? r.label} className="bar">{inner}</div>;
      })}
    </div>
  );
}

/** Right-hand detail panel. Escape or the backdrop closes it; focus returns where it was. */
export function Sheet({ onClose, children, label }: { onClose: () => void; children: React.ReactNode; label: string }) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      before?.focus?.();
    };
  }, [onClose]);
  return (
    <>
      <div className="backdrop" onClick={onClose} />
      <aside className="sheet" role="dialog" aria-modal="true" aria-label={label} tabIndex={-1} ref={ref}>
        <button className="sheet-close" onClick={onClose} aria-label="Close">✕</button>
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

/** Reloads every query on the page; for the "Refresh" affordances. */
export function useRefreshAll() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries();
}
