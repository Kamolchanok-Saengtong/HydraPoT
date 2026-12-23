"use client";
// Live: every command as it is typed, pushed over /ws/events (lib/live.tsx),
// on top of the recent backlog from /api/v1/feed. Filters work on both; a click
// on an address follows that attacker, a click on a line opens its session.
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useDrilldown } from "@/components/SessionSheet";
import { Fresh, PageHead, Panel } from "@/components/ui";
import { api } from "@/lib/api";
import { agentLabel, FI_LABEL, parseTs } from "@/lib/format";
import { useLive } from "@/lib/live";

interface Line { key: string; at: string; ip: string; cmd: string; agent: string; fi: number | null;
  session?: string; response?: string; fresh: boolean; login: boolean }

const AGENTS = ["all", "cowrie", "on_device", "cloud"] as const;
type Impact = "all" | "high";

export default function LivePage() {
  const { commands, skipped } = useLive();
  const backlog = useQuery({ queryKey: ["feed", "backlog"], queryFn: () => api.feed("all", 300) });
  const [hold, setHold] = useState<typeof commands | null>(null);
  const [text, setText] = useState("");
  const [agent, setAgent] = useState<(typeof AGENTS)[number]>("all");
  const [impact, setImpact] = useState<Impact>("all");
  const [logins, setLogins] = useState(false);
  const [output, setOutput] = useState(false);
  const [opened] = useState(() => Date.now());
  const { sheet, openSession, openSource } = useDrilldown();

  const live = hold ?? commands;
  const all: Line[] = useMemo(() => {
    const fromLive: Line[] = live.map((c) => ({
      key: `l${c.id}`, at: String(c.timestamp ?? ""), ip: String(c.src_ip ?? "?"),
      cmd: String(c.cmd ?? ""), agent: String(c.agent ?? ""), fi: typeof c.fi_score === "number" ? c.fi_score : null,
      session: c.session_id ? String(c.session_id) : undefined, response: c.response ? String(c.response) : undefined,
      fresh: (parseTs(String(c.timestamp ?? ""))?.getTime() ?? 0) > opened - 2000, login: false,
    }));
    const seen = new Set(fromLive.map((l) => `${l.at}|${l.cmd}`));
    const fromBacklog: Line[] = (backlog.data ?? [])
      .map((r, i) => ({ key: `b${i}`, at: r.at ?? r.ts, ip: r.ip, cmd: r.cmd, agent: r.agent, fi: r.fi, fresh: false, login: r.kind === "login" }))
      .filter((l) => !seen.has(`${l.at}|${l.cmd}`));
    return [...fromLive, ...fromBacklog].sort((a, b) => b.at.localeCompare(a.at));
  }, [live, backlog.data, opened]);

  const needle = text.trim().toLowerCase();
  const lines = all.filter((l) =>
    (logins || !l.login) &&
    (agent === "all" || l.agent === agent) &&
    (impact === "all" || (!l.login && (l.fi ?? 0) >= 3)) &&
    (!needle || l.ip.toLowerCase().includes(needle) || l.cmd.toLowerCase().includes(needle)));

  const sources = useMemo(() => {
    const m = new Map<string, number>();
    for (const l of lines) if (!l.login) m.set(l.ip, (m.get(l.ip) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [lines]);
  const high = lines.filter((l) => !l.login && (l.fi ?? 0) >= 3).length;
  const waiting = hold ? commands.length - hold.length : 0;
  const filtered = !!needle || agent !== "all" || impact !== "all";

  return (
    <>
      <PageHead title="Live" sub="Every command the moment an attacker types it. Click an address to follow that attacker.">
        <Fresh at={backlog.dataUpdatedAt || undefined} />
        <button className={`btn${hold ? "" : " btn-quiet"}`} onClick={() => setHold(hold ? null : commands)} aria-pressed={!!hold}>
          {hold ? `▶ Resume${waiting ? ` (${waiting} new)` : ""}` : "❚❚ Hold the view"}
        </button>
      </PageHead>

      <div className="row" style={{ marginBottom: 14, gap: 12 }}>
        <input className="input" style={{ width: 260 }} placeholder="Search an address or a command" value={text}
          onChange={(e) => setText(e.target.value)} aria-label="Search the feed" />
        <div className="seg seg-sm" role="group" aria-label="Agent that answered">
          {AGENTS.map((a) => <button key={a} aria-pressed={agent === a} onClick={() => setAgent(a)}>{a === "all" ? "All agents" : agentLabel(a)}</button>)}
        </div>
        <div className="seg seg-sm" role="group" aria-label="Impact">
          <button aria-pressed={impact === "all"} onClick={() => setImpact("all")}>Any impact</button>
          <button aria-pressed={impact === "high"} onClick={() => setImpact("high")}>High impact only</button>
        </div>
        <label className="row small" style={{ gap: 6, fontWeight: 600 }}>
          <input type="checkbox" checked={logins} onChange={(e) => setLogins(e.target.checked)} /> Logins and probes
        </label>
        <label className="row small" style={{ gap: 6, fontWeight: 600 }}>
          <input type="checkbox" checked={output} onChange={(e) => setOutput(e.target.checked)} /> What the attacker saw
        </label>
        {filtered && <button className="link-btn small" onClick={() => { setText(""); setAgent("all"); setImpact("all"); }}>Clear filters</button>}
      </div>

      <div className="grid g-main" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(0, 1fr)", alignItems: "start" }}>
        <div className="term">
          <div className="term-bar">
            <i style={{ background: "#ff6b5f" }} /><i style={{ background: "#f5b21b" }} /><i style={{ background: "#3fc56b" }} />
            <span className="grow">hydrapot · live attacker activity</span>
            <span>{lines.length} lines{hold ? " · held" : ""}{skipped > 0 && <span className="term-warn" title="The attack rate outran what the live stream carries; every command is still stored and searchable."> · {skipped.toLocaleString("en-US")} not streamed (flood)</span>}</span>
          </div>
          <div className="term-body" aria-live={hold ? "off" : "polite"} aria-relevant="additions" style={{ maxHeight: "calc(100vh - 230px)" }}>
            {lines.length === 0 && (
              <div className="term-empty">
                {backlog.isPending ? "Loading the recent backlog…" : filtered ? "Nothing matches these filters." : "Waiting for attacker activity. Commands appear here as they are typed."}
              </div>
            )}
            {lines.slice(0, 600).map((l) => (
              <div key={l.key} className={`term-line${l.fresh ? " new" : ""}`}>
                <span className="ts">{l.at.slice(5, 19).replace("-", "/")}</span>
                <button className="ip" style={{ border: 0, background: "none", font: "inherit", padding: 0, cursor: "pointer", textAlign: "left" }}
                  onClick={() => setText(l.ip)} title="Follow this address">{l.ip}</button>
                <span className={`ag ag-${l.login ? "login" : l.agent || "none"}`}>{l.login ? "login" : agentLabel(l.agent)}</span>
                <span className="fi" title={l.fi != null ? FI_LABEL[l.fi] : undefined}
                  style={{ color: (l.fi ?? 0) >= 3 && !l.login ? "#ff9f5a" : undefined }}>{l.login || l.fi == null ? "" : l.fi}</span>
                <span className="cmd">
                  {!l.login && <span className="term-prompt">$ </span>}{l.cmd}
                  {l.session && (
                    <button onClick={() => openSession(l.session!)} style={{ marginLeft: 10, background: "none", border: 0, color: "#a59c8d", cursor: "pointer", textDecoration: "underline", font: "inherit" }}>
                      open session
                    </button>
                  )}
                </span>
                {output && l.response && <span className="out">{l.response.slice(0, 800)}</span>}
              </div>
            ))}
          </div>
        </div>

        <div className="stack" style={{ position: "sticky", top: 20 }}>
          <div className="stats" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <div className="stat"><span className="stat-l">This visit</span><span className="stat-v">{commands.length}</span><span className="stat-s">pushed live</span></div>
            <button className="stat" onClick={() => setImpact(impact === "high" ? "all" : "high")}>
              <span className="stat-l">High impact</span><span className={`stat-v${high ? " alarm" : ""}`}>{high}</span><span className="stat-s">FI 3–4 in view</span>
            </button>
          </div>
          <Panel title="Most active in view" aside="click to follow">
            {sources.length === 0 ? <p className="muted small" style={{ margin: 0 }}>No commands in view.</p> : (
              <div className="bars">
                {sources.map(([ip, n]) => (
                  <div key={ip} className="row" style={{ justifyContent: "space-between", flexWrap: "nowrap" }}>
                    <button className="link-btn mono small" onClick={() => setText(ip)}>{ip}</button>
                    <span className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
                      <b className="num small">{n}</b>
                      <button className="btn btn-quiet btn-sm" onClick={() => openSource(ip)}>Profile</button>
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
          <p className="muted small" style={{ margin: 0 }}>
            The feed opens with the last 300 stored events, then grows live. Hold the view to read without it moving; nothing is lost while held.
          </p>
        </div>
      </div>
      {sheet}
    </>
  );
}
