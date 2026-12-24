"use client";
// The left rail: pages, live component status, auto-refresh, sign out.
// Investigation carries the open-alert count so it is visible from every page.
// The operator chooses its shape: full, or a slim rail of dots that pops open
// over the page on hover (or not, if they turn that off). Both are remembered.
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { useLive } from "@/lib/live";

const NAV = [
  ["/", "Overview", "#7DB7F2"],
  ["/investigate/", "Investigation", "#A596F4"],
  ["/live/", "Live", "#6FD8A0"],
  ["/intel/", "Threat Intel", "#F0768F"],
  ["/mitre/", "MITRE ATT&CK", "#F59E0B"],
  ["/soar/", "Response", "#7DB7F2"],
  ["/database/", "Database", "#F59E0B"],
] as const;

const KEY_COLLAPSED = "hs.rail.collapsed";
const KEY_HOVER = "hs.rail.hoverOpen";

/** A boolean kept in localStorage. Read after mount: the page is a static
 *  export, so the first render must match the server's. */
function useStored(key: string, initial: boolean): [boolean, (v: boolean) => void] {
  const [v, setV] = useState(initial);
  useEffect(() => {
    const raw = window.localStorage.getItem(key);
    if (raw !== null) setV(raw === "1");
  }, [key]);
  const set = useCallback((next: boolean) => {
    setV(next);
    try { window.localStorage.setItem(key, next ? "1" : "0"); } catch { /* private mode: keep it for this tab */ }
  }, [key]);
  return [v, set];
}

export function Sidebar() {
  const path = usePathname() || "/";
  const { components, paused, setPaused } = useLive();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);

  const [collapsed, setCollapsed] = useStored(KEY_COLLAPSED, false);
  const [hoverOpen, setHoverOpen] = useStored(KEY_HOVER, true);
  const [peek, setPeek] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  // A short delay, so sweeping the mouse to the browser's edge does not fling it open.
  const enter = () => {
    if (!collapsed || !hoverOpen) return;
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setPeek(true), 140);
  };
  const leave = () => { window.clearTimeout(timer.current); setPeek(false); };
  useEffect(() => { setPeek(false); }, [collapsed, hoverOpen, path]);

  // "[" toggles the rail, as in most editors; never while typing.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "[" || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      setCollapsed(!collapsed);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [collapsed, setCollapsed]);
  const mini = collapsed && !peek;

  // Rows to triage, not alerts: one bot's thousands of alerts are one group.
  const alerts = useQuery({ queryKey: ["alerts", "badge"], queryFn: () => api.alertGroups("new"), refetchInterval: 60_000 });
  const openAlerts = alerts.data?.total ?? 0;
  const newAlerts = alerts.data?.counts?.new ?? openAlerts;

  // The status panel arrives over the socket; until then ask once.
  const first = useQuery({ queryKey: ["components"], queryFn: api.components, enabled: components === null });
  const list = components ?? first.data ?? null;
  const up = (list ?? []).filter((c) => c.ok).length;
  const counted = (list ?? []).filter((c) => c.ok !== null).length;

  return (
    <>
      <button className="menu-toggle" aria-label={open ? "Close menu" : "Open menu"} aria-expanded={open} onClick={() => setOpen(!open)}>☰</button>
      <div className="rail-slot" data-collapsed={collapsed} aria-hidden="true" />
      <nav className="rail" data-open={open} data-collapsed={collapsed} data-peek={peek} data-mini={mini} aria-label="Dashboard"
        onMouseEnter={enter} onMouseLeave={leave}
        onFocus={() => { if (collapsed) setPeek(true); }}
        onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setPeek(false); }}>
        <div className="rail-top">
          <Link className="rail-brand" href="/" title="HydraPoT · HydraSentinel console">
            {/* eslint-disable-next-line @next/next/no-img-element -- served by the backend, not part of the static export */}
            <img src="/assets/hydrapot_logo.png" alt="" />
            <span className="lbl"><b>HydraPoT</b><small>HydraSentinel console</small></span>
          </Link>
          <button className="rail-collapse" onClick={() => setCollapsed(!collapsed)}
            aria-label={collapsed ? "Keep the sidebar open" : "Collapse the sidebar"} aria-pressed={collapsed}
            title={collapsed ? "Keep the sidebar open  [" : "Collapse the sidebar  ["}>
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="3" y="4" width="18" height="16" rx="3" /><path d="M9 4v16" />
              <path d={collapsed ? "M13 10l2 2-2 2" : "M16 10l-2 2 2 2"} />
            </svg>
          </button>
        </div>
        {NAV.map(([href, label, dot]) => {
          const active = href === "/" ? path === "/" : path.startsWith(href.replace(/\/$/, ""));
          return (
            <Link key={href} href={href} className="nav-item" aria-current={active ? "page" : undefined}
              title={mini ? label : undefined} style={{ "--dot": dot } as React.CSSProperties}>
              <span className="lbl">{label}</span>
              {href === "/investigate/" && openAlerts > 0 && <span className="nav-badge" title={`${openAlerts.toLocaleString("en-US")} to triage (${newAlerts.toLocaleString("en-US")} new alerts)`} aria-label={`${openAlerts} to triage`}>{openAlerts > 999 ? "999+" : openAlerts}</span>}
            </Link>
          );
        })}

        <div className="rail-sep" />
        <div className="rail-h"><span className="lbl">Components</span>{list && <span className="num">{up}/{counted}<span className="lbl"> up</span></span>}</div>
        {list === null ? (
          <div className="rail-status-row" style={{ color: "var(--rail-mut)" }}><span className="lbl">Checking…</span></div>
        ) : list.map((c) => {
          const s = c.ok === null ? "off" : c.ok ? "ok" : "down";
          return (
            <div key={c.name} className="rail-status-row" title={mini ? `${c.name}: ${s === "ok" ? "online" : s === "down" ? "offline" : "not used"}` : c.detail}>
              <span className={`d ${s}`} /><span className="lbl">{c.name}</span>
              <span className={`st ${s} lbl`}>{s === "ok" ? "Online" : s === "down" ? "Offline" : "Not used"}</span>
            </div>
          );
        })}

        <div className="rail-foot">
          <label className="rail-toggle" title={mini ? `Auto-refresh ${paused ? "off" : "on"}` : undefined}>
            <span className="lbl">Auto-refresh</span>
            <span className="switch">
              <input type="checkbox" checked={!paused} onChange={(e) => setPaused(!e.target.checked)} aria-label="Auto-refresh" />
              <span />
            </span>
          </label>
          {!mini && (
            <label className="rail-toggle" title="When the sidebar is collapsed, open it while the mouse is over it">
              <span className="lbl">Open on hover</span>
              <span className="switch">
                <input type="checkbox" checked={hoverOpen} onChange={(e) => setHoverOpen(e.target.checked)} aria-label="Open the collapsed sidebar on hover" />
                <span />
              </span>
            </label>
          )}
          <a className="rail-link" href="/_hp/logout" title={mini ? "Sign out" : undefined}>
            <svg className="ico" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3" /><path d="M10 17l-5-5 5-5" /><path d="M5 12h11" />
            </svg>
            <span className="lbl">Sign out</span>
          </a>
        </div>
      </nav>
    </>
  );
}
