"use client";
// The left rail: pages, live component status, auto-refresh, sign out.
// Investigation carries the open-alert count so it is visible from every page.
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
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

export function Sidebar() {
  const path = usePathname() || "/";
  const { components, paused, setPaused } = useLive();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);

  const alerts = useQuery({ queryKey: ["alerts", "badge"], queryFn: () => api.alerts("new"), refetchInterval: 60_000 });
  const openAlerts = alerts.data?.total ?? 0;

  // The status panel arrives over the socket; until then ask once.
  const first = useQuery({ queryKey: ["components"], queryFn: api.components, enabled: components === null });
  const list = components ?? first.data ?? null;
  const up = (list ?? []).filter((c) => c.ok).length;
  const counted = (list ?? []).filter((c) => c.ok !== null).length;

  return (
    <>
      <button className="menu-toggle" aria-label={open ? "Close menu" : "Open menu"} aria-expanded={open} onClick={() => setOpen(!open)}>☰</button>
      <nav className="rail" data-open={open} aria-label="Dashboard">
        <Link className="rail-brand" href="/">
          {/* eslint-disable-next-line @next/next/no-img-element -- served by the backend, not part of the static export */}
          <img src="/assets/hydrapot_logo.png" alt="" />
          <span><b>HydraPoT</b><small>HydraSentinel console</small></span>
        </Link>
        {NAV.map(([href, label, dot]) => {
          const active = href === "/" ? path === "/" : path.startsWith(href.replace(/\/$/, ""));
          return (
            <Link key={href} href={href} className="nav-item" aria-current={active ? "page" : undefined}
              style={{ "--dot": dot } as React.CSSProperties}>
              {label}
              {href === "/investigate/" && openAlerts > 0 && <span className="nav-badge" title={`${openAlerts.toLocaleString("en-US")} new alerts, not yet acknowledged`} aria-label={`${openAlerts} new alerts`}>{openAlerts > 999 ? "999+" : openAlerts}</span>}
            </Link>
          );
        })}

        <div className="rail-sep" />
        <div className="rail-h"><span>Components</span>{list && <span className="num">{up}/{counted} up</span>}</div>
        {list === null ? (
          <div className="rail-status-row" style={{ color: "var(--rail-mut)" }}>Checking…</div>
        ) : list.map((c) => {
          const s = c.ok === null ? "off" : c.ok ? "ok" : "down";
          return (
            <div key={c.name} className="rail-status-row" title={c.detail}>
              <span className={`d ${s}`} />{c.name}
              <span className={`st ${s}`}>{s === "ok" ? "Online" : s === "down" ? "Offline" : "Not used"}</span>
            </div>
          );
        })}

        <div className="rail-foot">
          <label className="rail-toggle">
            Auto-refresh
            <span className="switch">
              <input type="checkbox" checked={!paused} onChange={(e) => setPaused(!e.target.checked)} />
              <span />
            </span>
          </label>
          <a className="rail-link" href="/_hp/logout">Sign out</a>
        </div>
      </nav>
    </>
  );
}
