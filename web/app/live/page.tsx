"use client";
// Live: every command as it is typed, pushed over /ws/events (lib/live.tsx).
// Opens with the recent backlog from /api/v1/feed, then grows from the socket.
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useDrilldown } from "@/components/SessionSheet";
import { Empty, PageHead } from "@/components/ui";
import { api } from "@/lib/api";
import { agentLabel, FI_COLOR } from "@/lib/format";
import { useLive } from "@/lib/live";

interface Line { key: string; time: string; ip: string; cmd: string; agent: string; fi: number | null;
  session?: string; response?: string; fresh: boolean; login: boolean }

const AGENTS = ["all", "cowrie", "on_device", "cloud"] as const;

export default function LivePage() {
  const { commands, state } = useLive();
  const backlog = useQuery({ queryKey: ["feed", "backlog"], queryFn: () => api.feed("all", 200) });
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<typeof commands>([]);
  const [ip, setIp] = useState("");
  const [agent, setAgent] = useState<(typeof AGENTS)[number]>("all");
  const [showOutput, setShowOutput] = useState(false);
  const { sheet, openSession } = useDrilldown();

  const live = paused ? frozen : commands;
  const lines: Line[] = useMemo(() => {
    const fromLive: Line[] = live.map((c) => ({
      key: `l${c.id}`, time: String(c.timestamp ?? "").slice(11, 19), ip: String(c.src_ip ?? "?"),
      cmd: String(c.cmd ?? ""), agent: String(c.agent ?? ""), fi: typeof c.fi_score === "number" ? c.fi_score : null,
      session: c.session_id ? String(c.session_id) : undefined, response: c.response ? String(c.response) : undefined,
      fresh: true, login: false,
    }));
    // Logins and commands come as two blocks; one timeline, newest first.
    const fromBacklog: Line[] = [...(backlog.data ?? [])]
      .sort((a, b) => (b.at ?? b.ts).localeCompare(a.at ?? a.ts))
      .map((r, i) => ({
        key: `b${i}`, time: r.ts, ip: r.ip, cmd: r.cmd, agent: r.agent, fi: r.fi, fresh: false, login: r.kind === "login",
      }));
    return [...fromLive, ...fromBacklog].filter(
      (l) => (!ip || l.ip.includes(ip.trim())) && (agent === "all" || l.agent === agent),
    );
  }, [live, backlog.data, ip, agent]);

  const togglePause = () => {
    if (!paused) setFrozen(commands);
    setPaused(!paused);
  };

  return (
    <>
      <PageHead title="Live" sub="Commands appear the moment an attacker types them">
        <span className="link-state"><span className={`dot ${state === "live" ? "dot-live" : "dot-wait"}`} />
          {state === "live" ? "Streaming" : "Reconnecting…"}</span>
        <button className="btn" onClick={togglePause} aria-pressed={paused}>{paused ? "▶ Resume" : "❚❚ Pause"}</button>
      </PageHead>

      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", margin: "16px 0", alignItems: "center" }}>
        <input className="input" style={{ maxWidth: 220 }} placeholder="Filter by source IP" value={ip}
          onChange={(e) => setIp(e.target.value)} aria-label="Filter by source IP" />
        <div className="seg" role="group" aria-label="Agent">
          {AGENTS.map((a) => (
            <button key={a} aria-pressed={agent === a} onClick={() => setAgent(a)}>{a === "all" ? "All agents" : agentLabel(a)}</button>
          ))}
        </div>
        <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: "0.82rem", fontWeight: 600 }}>
          <input type="checkbox" checked={showOutput} onChange={(e) => setShowOutput(e.target.checked)} /> Show what the attacker saw
        </label>
        {paused && commands.length > frozen.length && (
          <span className="chip">{commands.length - frozen.length} new while paused</span>
        )}
      </div>

      <div className="terminal">
        <div className="term-chrome">
          <span className="term-dot" style={{ background: "#FF5F56" }} />
          <span className="term-dot" style={{ background: "#FFBD2E" }} />
          <span className="term-dot" style={{ background: "#27C93F" }} />
          <span className="term-title">hydrapot — live attacker activity</span>
        </div>
        <div className="term-body" aria-live="polite" aria-relevant="additions">
          {lines.length === 0 ? (
            <div style={{ color: "#8b949e" }}>Waiting for attacker activity…</div>
          ) : (
            lines.map((l) => (
              <div key={l.key} style={l.fresh ? { animation: "fresh-term 2s ease-out" } : undefined}>
                <div className="term-line">
                  <span className="term-time">{l.time}</span>
                  <span className="term-ip">{l.ip}</span>
                  <span className={`term-agent-${l.agent}`} style={{ minWidth: 76 }}>{l.login ? "login" : l.agent || "—"}</span>
                  {l.fi != null && !l.login && (
                    <span style={{ color: FI_COLOR[l.fi] ?? "#8b949e" }} title={`FI ${l.fi}`}>FI{l.fi}</span>
                  )}
                  <span className="cmd">
                    {l.login ? "" : "$ "}{l.cmd}
                    {l.session && (
                      <button onClick={() => openSession(l.session!)} style={{ marginLeft: 10, background: "none",
                        border: 0, color: "#8b949e", cursor: "pointer", textDecoration: "underline", font: "inherit" }}>
                        session
                      </button>
                    )}
                  </span>
                </div>
                {showOutput && l.response && <div className="term-out">{l.response.slice(0, 600)}</div>}
              </div>
            ))
          )}
        </div>
      </div>
      {backlog.isError && <Empty>Could not load the backlog: {backlog.error.message}</Empty>}
      <p className="muted mono" style={{ fontSize: "0.72rem", marginTop: 10 }}>
        {commands.length} live this visit · the last 200 before it from the database
      </p>
      {sheet}
    </>
  );
}
