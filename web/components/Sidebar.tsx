"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { useLive, type LinkState } from "@/lib/live";

const NAV = [
  ["/", "Summary"],
  ["/live/", "Live"],
  ["/investigate/", "Investigation"],
  ["/intel/", "Threat Intel"],
  ["/mitre/", "MITRE ATT&CK"],
  ["/soar/", "SOAR"],
  ["/database/", "Database"],
  ["/assistant/", "Assistant"],
] as const;

const LINK_LABEL: Record<LinkState, string> = { connecting: "Connecting…", live: "Live", reconnecting: "Reconnecting…" };

export function Sidebar() {
  const path = usePathname() || "/";
  const { state, components } = useLive();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);

  return (
    <>
      <button className="menu-btn" aria-label="Menu" aria-expanded={open} onClick={() => setOpen(!open)}>☰</button>
      <nav className="sidebar" data-open={open} aria-label="Dashboard">
        <div className="brand"><span className="brand-mark" aria-hidden>🍯</span>HydraSentinel</div>
        <div className="caption">HydraPoT honeypot console</div>
        <div className="link-state" role="status">
          <span className={`dot ${state === "live" ? "dot-live" : "dot-wait"}`} />
          {LINK_LABEL[state]}
        </div>
        <div className="divider" />
        <div className="nav">
          {NAV.map(([href, label]) => {
            const active = href === "/" ? path === "/" : path.startsWith(href.replace(/\/$/, ""));
            return (
              <Link key={href} href={href} className="nav-pill" aria-current={active ? "page" : undefined}>
                {label}
              </Link>
            );
          })}
        </div>
        <div className="divider" />
        <div className="caption" style={{ fontWeight: 700, color: "var(--ink)" }}>Components</div>
        <div className="status-list">
          {components === null ? (
            <div className="caption">Waiting for the first check…</div>
          ) : (
            components.map((c) => (
              <div key={c.name} className="status-row" title={c.detail}>
                <span className={`dot ${c.ok === null ? "dot-off" : c.ok ? "dot-live" : "dot-down"}`} />
                {c.name}
                <span className="detail">{c.ok === null ? "off" : c.detail}</span>
              </div>
            ))
          )}
        </div>
        <a className="caption" href="/" style={{ textDecoration: "underline" }}>Classic dashboard</a>
        <a className="signout" href="/_hp/logout">Sign out</a>
      </nav>
    </>
  );
}
