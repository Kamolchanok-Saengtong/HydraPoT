"use client";
// Overview: does anything need a person right now, and what have attackers been
// doing. Order follows PRODUCT.md: what needs attention first (open alerts, the
// live ticker), then the shape of the activity, then the engine's own numbers.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useMemo, useRef, useState } from "react";
import { useAnalyst } from "@/components/AiWidget";
import { ActivityChart, ShareBar, type ActivityPoint } from "@/components/charts";
import Plot, { type Figure } from "@/components/Plot";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Fresh, PageHead, Panel, Severity, Skeleton, Stat, Tactic, WindowPicker, useNow } from "@/components/ui";
import { useSince } from "./providers";
import { api } from "@/lib/api";
import { AGENT_COLOR, agentLabel, ago, duration, num, parseTs, tacticColor, tacticRank } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { Alert, OverviewSession, Since, SummaryView } from "@/lib/types";

const WINDOW_TEXT: Record<Since, string> = { "15m": "in the last 15 minutes", "1h": "in the last hour", "24h": "in the last 24 hours", "7d": "in the last 7 days", all: "since capture began" };

export default function OverviewPage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["views", "summary", since], queryFn: () => api.summaryView(since), placeholderData: (p) => p });
  const drill = useDrilldown();
  const v = q.data;

  return (
    <>
      <PageHead title="Overview" sub={<>What attackers did on the honeypot {WINDOW_TEXT[since]}.</>}>
        <Fresh at={q.dataUpdatedAt || undefined} />
        <WindowPicker />
      </PageHead>

      {q.isError && !v && <div className="error-box">Could not load the overview: {q.error.message}</div>}
      {!v && q.isPending && <div className="stack"><Skeleton h={280} /><Skeleton h={96} /><Skeleton h={300} /></div>}
      {v && (!v.any_data || v.empty_window) && <FirstRun v={v} />}
      {v && v.any_data && !v.empty_window && (
        <div style={{ opacity: q.isPlaceholderData ? 0.6 : 1, transition: "opacity 150ms" }}>
          {v.range_note && <div className="note" style={{ marginBottom: 16 }}>{v.range_note}</div>}
          <div className="attention">
            <AlertsCard v={v} />
            <Ticker onSource={drill.openSource} onSession={drill.openSession} />
          </div>
          <KeyNumbers v={v} />

          <div className="grid g-main" style={{ marginTop: 16 }}>
            <Panel title="Activity" aside="commands (bars) · login attempts (line)">
              <ActivityChart data={timeline(v)} />
            </Panel>
            <Panel title="Top sources" aside="by commands · click to open">
              <Bars mono rows={v.overview.source_ips.slice().sort((a, b) => b.commands - a.commands)
                .map((s) => ({ label: s.src_ip, n: s.commands, key: s.src_ip, title: `${s.sessions} sessions, last seen ${s.last_seen}` }))}
                onPick={drill.openSource} limit={7} />
            </Panel>
          </div>

          <SessionQueue sessions={v.overview.sessions} onOpen={drill.openSession} />

          <div className="section">
            <div className="section-head"><div><h2>Behaviour</h2><p>How the commands map to ATT&CK, and what they left behind.</p></div></div>
            <div className="grid g-3">
              <Panel title="Tactics" aside={<Link href="/mitre/">Matrix →</Link>}>
                <Bars rows={Object.entries(v.overview.mitre.tactics).sort((a, b) => tacticRank(a[0]) - tacticRank(b[0]))
                  .map(([t, n]) => ({ label: t, n, color: tacticColor(t) }))} />
                <p className="muted small" style={{ margin: "12px 0 0" }}>
                  {v.overview.mitre.coverage.tagged} of {v.overview.mitre.coverage.total} commands mapped to a technique.
                </p>
              </Panel>
              <Panel title="Top techniques" aside="click for sessions"><TechniqueBars v={v} /></Panel>
              <Panel title="Indicators" aside={<Link href="/intel/">Threat Intel →</Link>}><IndicatorBars v={v} /></Panel>
            </div>
          </div>

          <div className="grid g-3" style={{ marginTop: 16 }}>
            <Panel title="Login funnel"><Funnel v={v} /></Panel>
            <Panel title="Credentials tried" aside={v.auth ? `${num(v.auth.unique)} unique` : undefined}><Credentials v={v} /></Panel>
            <Panel title="Session length"><SessionShape v={v} /></Panel>
          </div>

          {v.map.geolocated > 0 && (
            <div className="section">
              <Panel title="Where attacks come from" aside={`${num(v.map.geolocated)} geolocated sources`}>
                <Plot figure={originMap(v)} geo height={340} />
              </Panel>
            </div>
          )}

          <Engine v={v} />
          <p className="muted small" style={{ marginTop: 28 }}>
            {v.sensors} sensor{v.sensors === 1 ? "" : "s"} · window {v.overview.window.start} → {v.overview.window.end} UTC
          </p>
        </div>
      )}
      {drill.sheet}
    </>
  );
}

/** Shade each country by commands from it: a filled landmass reads as "from
 *  here" at a glance, where a dot on a city centroid has to be interpreted. */
function originMap(v: SummaryView): Figure {
  const c = v.map.countries;
  return {
    data: [{
      type: "choropleth", locationmode: "country names", locations: c.map((x) => x.country), z: c.map((x) => x.commands),
      customdata: c.map((x) => x.sources), zmin: 0, zmax: Math.max(1, ...c.map((x) => x.commands)), showscale: false,
      colorscale: [[0, "#FCE3DF"], [0.45, "#E8735F"], [1, "#C8261B"]], marker: { line: { color: "rgba(23,21,18,0.26)", width: 0.6 } },
      hovertemplate: "<b>%{location}</b><br>%{z} commands from %{customdata} source(s)<extra></extra>",
    }],
    layout: {
      paper_bgcolor: "rgba(0,0,0,0)", margin: { t: 0, b: 0, l: 0, r: 0 }, dragmode: false,
      font: { family: "Inter, sans-serif", color: "#171512" },
      geo: { projection: { type: "equirectangular" }, bgcolor: "rgba(0,0,0,0)", showland: true, landcolor: "#FBEFC9",
        showocean: true, oceancolor: "#FFFFFF", showlakes: true, lakecolor: "#FFFFFF", showcountries: true,
        countrycolor: "rgba(23,21,18,0.26)", coastlinecolor: "rgba(23,21,18,0.26)", showframe: false,
        lonaxis: { range: [-180, 180] }, lataxis: { range: [-56, 80] } },
    },
  };
}

function timeline(v: SummaryView): ActivityPoint[] {
  const tl = v.overview.timeline;
  const multiDay = tl.length > 0 && tl[0].bucket_start.slice(0, 10) !== tl[tl.length - 1].bucket_start.slice(0, 10);
  return tl.map((b) => ({
    t: b.bucket_start,
    label: multiDay ? b.bucket_start.slice(5, 16).replace("-", "/") : b.bucket_start.slice(11, 16),
    commands: b.commands,
    logins: b.logins,
  }));
}

/* ── What needs a person ──────────────────────────────────────────────── */

const SEV_ORDER = ["critical", "high", "medium", "low", "info", "unrated"];

function AlertsCard({ v }: { v: SummaryView }) {
  const qc = useQueryClient();
  const ack = useMutation({
    mutationFn: (a: Alert) => api.setAlertState(a.alert_key, "acknowledged", a.instance),
    onSuccess: () => qc.invalidateQueries(),
  });
  const open = v.alerts.open;
  const total = open.length + v.alerts.more;
  if (!total) {
    return (
      <section className="alerts quiet" aria-label="Open alerts">
        <div className="alerts-head"><h2>Open alerts</h2><Link className="small" href="/investigate/">Investigation →</Link></div>
        <div className="calm">
          <span className="calm-mark" aria-hidden>✓</span>
          <div><h3>Nothing needs you right now</h3>
            <p>No open alerts. New ones appear here, and pop up on any page, the moment a detection fires.</p></div>
        </div>
      </section>
    );
  }
  return (
    <section className="alerts" aria-label="Open alerts">
      <div className="alerts-head">
        <h2>Open alerts <span className="count">{total}</span></h2>
        <span className="chips">
          {SEV_ORDER.map((s) => [s, open.filter((a) => (a.severity ?? "unrated").toLowerCase() === s).length] as const)
            .filter(([, n]) => n).map(([s, n]) => <span key={s} className={`sev sev-${s}`}>{n} {s}</span>)}
        </span>
      </div>
      <div className="alert-list">
        {open.map((a) => (
          <div key={a.alert_key} className={`alert-item${a.state === "acknowledged" ? " acked" : ""}`} style={{ cursor: "default" }}>
            <Severity value={a.severity} />
            <Link className="t" href={`/investigate/?alert=${encodeURIComponent(a.alert_key)}`} style={{ textDecoration: "none" }}>{a.title ?? a.alert_rule}</Link>
            {a.state === "new"
              ? <button className="btn btn-quiet btn-sm" disabled={ack.isPending} onClick={() => ack.mutate(a)}>Acknowledge</button>
              : <span className="when">acknowledged</span>}
            <span className="f">{a.distinct_sources ?? 1} source{a.distinct_sources === 1 ? "" : "s"} · {a.member_count ?? 1} session{a.member_count === 1 ? "" : "s"} · last {ago(a.last_seen)}</span>
          </div>
        ))}
      </div>
      <div className="alerts-foot">
        <span className="muted">{v.alerts.more > 0 ? `and ${v.alerts.more} more` : "Newest first"}</span>
        <Link href="/investigate/">Open Investigation →</Link>
      </div>
    </section>
  );
}

type TickRow = { key: string; at: string; ip: string; cmd: string; session?: string; login: boolean; fresh: boolean };

/** The last commands, newest on top: the live socket on top of the stored backlog. */
function Ticker({ onSource, onSession }: { onSource: (ip: string) => void; onSession: (id: string) => void }) {
  const { since } = useSince();
  const { commands, state, paused } = useLive();
  const [logins, setLogins] = useState(false);
  const [mounted] = useState(() => Date.now());
  useNow(15_000);
  const backlog = useQuery({ queryKey: ["feed", "ticker", since], queryFn: () => api.feed(since, 120) });
  const rows = useMemo<TickRow[]>(() => {
    const live: TickRow[] = commands.map((c) => ({
      key: `l${c.id}`, at: String(c.timestamp ?? ""), ip: String(c.src_ip ?? ""), cmd: String(c.cmd ?? ""),
      session: c.session_id, login: false, fresh: (parseTs(String(c.timestamp ?? ""))?.getTime() ?? 0) > mounted - 2000,
    }));
    const stored: TickRow[] = (backlog.data ?? []).map((r, i) => ({
      key: `b${i}${r.at}`, at: r.at ?? r.ts, ip: r.ip, cmd: r.cmd, login: r.kind === "login", fresh: false,
    }));
    const seen = new Set(live.map((r) => `${r.at}|${r.cmd}`));
    return [...live, ...stored.filter((r) => !seen.has(`${r.at}|${r.cmd}`))]
      .filter((r) => logins || !r.login)
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 14);
  }, [commands, backlog.data, logins, mounted]);

  return (
    <section className="ticker" aria-label="Latest attacker commands">
      <div className="ticker-head">
        <span><b>Live</b> · {state === "live" ? (paused ? "streaming, page refresh paused" : "streaming") : "reconnecting…"}</span>
        <span className="row" style={{ gap: 12 }}>
          <label className="row" style={{ gap: 6, color: "var(--rail-mut)", fontSize: "0.75rem", cursor: "pointer" }}>
            <input type="checkbox" checked={logins} onChange={(e) => setLogins(e.target.checked)} /> show logins
          </label>
          <Link href="/live/">Full feed →</Link>
        </span>
      </div>
      <div className="ticker-body">
        {rows.length === 0 && <div className="ticker-empty">{backlog.isPending ? "Loading…" : "No commands in this window. New ones stream in here as attackers type them."}</div>}
        {rows.map((r) => (
          <button key={r.key} className={`ticker-row${r.login ? " login" : ""}${r.fresh ? " new" : ""}`}
            onClick={() => (r.session ? onSession(r.session) : onSource(r.ip))}
            title={r.session ? "Open this session" : "Open this source"}>
            <span className="ts">{r.at.slice(11, 19)}</span>
            <span className="ip">{r.ip}</span>
            <span className="c">{r.login ? r.cmd : <><span className="term-prompt">$ </span>{r.cmd}</>}</span>
          </button>
        ))}
      </div>
    </section>
  );
}

function KeyNumbers({ v }: { v: SummaryView }) {
  const a = v.overview.activity;
  return (
    <div className="stats" aria-label="Key numbers">
      <Stat label="Commands" value={num(a.command_count)} sub={`${num(v.overview.mitre.coverage.tagged)} mapped to ATT&CK`} href="/live/" />
      <Stat label="Sessions" value={num(a.session_count)} sub={a.active_sessions ? `${a.active_sessions} active now` : "none active now"} href="/investigate/" />
      <Stat label="Source IPs" value={num(a.distinct_src_ips)} sub={`${num(v.overview.funnel.connections)} connections`} href="/intel/" />
      <Stat label="High-impact commands" value={num(v.high_impact)} tone={v.high_impact ? "alarm" : undefined}
        sub="download, service, privilege, delete" href="/live/" />
      <Stat label="Techniques" value={num(v.overview.mitre.techniques.length)} sub={`${Object.keys(v.overview.mitre.tactics).length} tactics`} href="/mitre/" />
      <Stat label="Indicators" value={num(v.overview.iocs.distinct_total)}
        sub={v.overview.iocs.compared ? `${v.overview.iocs.new_vs_prev} new vs previous window` : "unique values"} href="/intel/" />
    </div>
  );
}

/* ── Sessions to look at first ─────────────────────────────────────────── */

type Rank = "impact" | "commands" | "recent";
const RANKS: [Rank, string][] = [["impact", "Most techniques"], ["commands", "Most commands"], ["recent", "Latest"]];

function SessionQueue({ sessions, onOpen }: { sessions: OverviewSession[]; onOpen: (id: string) => void }) {
  const [rank, setRank] = useState<Rank>("impact");
  const [all, setAll] = useState(false);
  const { ask } = useAnalyst();
  const sorted = useMemo(() => {
    const s = sessions.slice();
    if (rank === "impact") s.sort((a, b) => b.technique_count - a.technique_count || b.tactic_count - a.tactic_count || b.commands - a.commands);
    if (rank === "commands") s.sort((a, b) => b.commands - a.commands);
    if (rank === "recent") s.sort((a, b) => b.last_seen.localeCompare(a.last_seen));
    return s;
  }, [sessions, rank]);
  const shown = all ? sorted : sorted.slice(0, 8);
  return (
    <div className="section">
      <div className="section-head">
        <div><h2>Sessions to look at first</h2><p>Click a row for the full transcript, ATT&CK mapping and indicators.</p></div>
        <div className="seg seg-sm" role="group" aria-label="Rank sessions by">
          {RANKS.map(([k, l]) => <button key={k} aria-pressed={rank === k} onClick={() => setRank(k)}>{l}</button>)}
        </div>
      </div>
      <section className="panel" style={{ padding: 0, overflow: "hidden" }}>
        {sorted.length === 0 ? <div style={{ padding: 18 }}><Empty title="No sessions in this window" /></div> : (
          <div className="table-wrap" style={{ margin: 0, borderTop: 0 }}>
            <table className="t">
              <thead><tr><th>Session</th><th>Source</th><th className="r">Commands</th><th>Tactics</th><th className="r">Techniques</th><th>Last seen</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {shown.map((s) => (
                  <tr key={s.session_id} className="click" tabIndex={0} onClick={() => onOpen(s.session_id)}
                    onKeyDown={(e) => e.key === "Enter" && onOpen(s.session_id)}>
                    <td className="id">{s.session_id}</td>
                    <td className="ip">{s.src_ip}</td>
                    <td className="r num">{s.commands}</td>
                    <td><div className="chips">{s.tactics.slice().sort((a, b) => tacticRank(a) - tacticRank(b)).map((t) => <Tactic key={t} name={t} />)}{!s.tactics.length && <span className="muted">—</span>}</div></td>
                    <td className="r num">{s.technique_count}</td>
                    <td className="nowrap muted">{ago(s.last_seen)}</td>
                    <td className="r">
                      <button className="btn btn-quiet btn-sm" title="Ask the AI analyst to explain this session"
                        onClick={(e) => { e.stopPropagation(); ask(`Explain session ${s.session_id}: what did the attacker try to do, in order, and how dangerous was it?`); }}>
                        Explain
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {sorted.length > 8 && (
          <div style={{ padding: "12px 20px", borderTop: "1px solid var(--line)" }}>
            <button className="link-btn small" onClick={() => setAll(!all)}>{all ? "Show the top 8" : `Show all ${sorted.length} sessions`}</button>
          </div>
        )}
      </section>
    </div>
  );
}

/* ── Behaviour ─────────────────────────────────────────────────────────── */

function LinkBars({ rows }: { rows: { key: string; href: string; label: React.ReactNode; title?: string; n: number; color?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <div className="bars">
      {rows.map((r) => (
        <Link key={r.key} className="bar" href={r.href} style={{ textDecoration: "none" }}>
          <span className="bar-l" title={r.title}>{r.label}</span>
          <span className="bar-track"><span className="bar-fill" style={{ display: "block", width: `${(r.n / max) * 100}%`, background: r.color }} /></span>
          <span className="bar-n">{r.n}</span>
        </Link>
      ))}
    </div>
  );
}

function TechniqueBars({ v }: { v: SummaryView }) {
  const t = v.overview.mitre.techniques;
  if (!t.length) return <Empty>No command mapped to a technique yet.</Empty>;
  return <LinkBars rows={t.slice(0, 7).map((x) => ({
    key: x.technique_id, href: `/mitre/?t=${encodeURIComponent(x.technique_id)}`, title: x.name, n: x.count,
    label: <><span className="tech muted">{x.technique_id}</span> {x.name}</>,
  }))} />;
}

const IOC_LABEL: Record<string, string> = { ip: "IP addresses", url: "URLs", domain: "Domains", hash: "File hashes", credential: "Credentials", file: "Files", email: "Emails" };

function IndicatorBars({ v }: { v: SummaryView }) {
  const rows = Object.entries(v.overview.iocs.by_type).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return <Empty>No indicators extracted in this window.</Empty>;
  return (
    <>
      <LinkBars rows={rows.map(([t, n]) => ({ key: t, href: `/intel/?type=${encodeURIComponent(t)}`, label: IOC_LABEL[t] ?? t, n, color: "#b04f07" }))} />
      {v.overview.iocs.recurring > 0 && <p className="muted small" style={{ margin: "10px 0 0" }}>{v.overview.iocs.recurring} also seen in an earlier window.</p>}
    </>
  );
}

function Funnel({ v }: { v: SummaryView }) {
  const f = v.overview.funnel;
  const steps: [string, number, string][] = [
    ["TCP connections", f.connections, "#8a8175"],
    ["Login attempts", f.login_attempts, "#f5b21b"],
    ["Sessions with commands", v.overview.activity.session_count, "#b04f07"],
  ];
  const max = Math.max(1, ...steps.map((s) => s[1]));
  return (
    <div className="funnel">
      {steps.map(([l, n, c]) => (
        <div key={l} className="funnel-step">
          <span className="fl">{l}</span><span className="fv">{num(n)}</span>
          <span className="bar-track"><span className="bar-fill" style={{ display: "block", width: `${Math.max(1.5, (n / max) * 100)}%`, background: c }} /></span>
        </div>
      ))}
      <p className="muted small" style={{ margin: "2px 0 0" }}>
        From {num(f.distinct_auth_ips)} address{f.distinct_auth_ips === 1 ? "" : "es"}
        {f.refused_capacity ? ` · ${num(f.refused_capacity)} refused at capacity` : ""}.
      </p>
    </div>
  );
}

function Credentials({ v }: { v: SummaryView }) {
  if (!v.auth || (!v.auth.users.length && !v.auth.passwords.length)) return <Empty>No login attempts recorded.</Empty>;
  const list = (title: string, rows: [string, number][]) => (
    <div style={{ minWidth: 0 }}>
      <div className="muted small" style={{ fontWeight: 650, marginBottom: 4 }}>{title}</div>
      {rows.slice(0, 6).map(([k, n]) => (
        <div key={k} className="row" style={{ justifyContent: "space-between", flexWrap: "nowrap", padding: "4px 0", borderBottom: "1px solid var(--line)", fontSize: "0.8rem" }}>
          <span className="mono wrap-any">{k || <span className="muted">(empty)</span>}</span><b className="num">{n}</b>
        </div>
      ))}
    </div>
  );
  return <div className="grid g-2" style={{ gap: 18 }}>{list("Usernames", v.auth.users)}{list("Passwords", v.auth.passwords)}</div>;
}

function SessionShape({ v }: { v: SummaryView }) {
  const s = v.overview.session_stats;
  return (
    <>
      <div className="facts" style={{ marginTop: 0, gridTemplateColumns: "repeat(3, minmax(0, 1fr))" }}>
        <div className="fact"><div className="fact-l">Typical</div><div className="fact-v">{duration(s.duration_p50_s)}</div></div>
        <div className="fact"><div className="fact-l">Longest 10%</div><div className="fact-v">{duration(s.duration_p90_s)}+</div></div>
        <div className="fact"><div className="fact-l">Commands</div><div className="fact-v">~{s.commands_p50}</div></div>
      </div>
      <Bars rows={Object.entries(s.duration_bands).map(([label, n]) => ({ label, n, color: "#7DB7F2" }))} />
    </>
  );
}

/* ── The engine: routing, cost, latency ───────────────────────────────── */

function Engine({ v }: { v: SummaryView }) {
  const op = v.overview.operational;
  const used = Object.entries(op.agents_used);
  const total = used.reduce((a, [, n]) => a + n, 0);
  const cowriePct = total ? Math.round(((op.agents_used.cowrie ?? 0) / total) * 100) : 0;
  return (
    <details className="fold section">
      <summary>
        <h2>Honeypot engine</h2>
        <span className="aside">{num(total)} answers · {cowriePct}% by Cowrie · avg {Math.round(op.avg_latency_ms)} ms · {v.savings.cloud_avoided_pct.toFixed(0)}% cloud spend avoided</span>
      </summary>
      <div className="fold-body stack">
        <div>
          <div className="muted small" style={{ fontWeight: 650, marginBottom: 8 }}>Who answered the attackers</div>
          <ShareBar parts={used.map(([a, n]) => ({ label: agentLabel(a), n, color: AGENT_COLOR[a] ?? "#8a8175" }))} />
        </div>
        <div className="stats stats-quiet">
          <Stat label="Average answer time" value={`${Math.round(op.avg_latency_ms)} ms`} />
          <Stat label="Cloud cost" value={`$${op.cloud_cost_usd.toFixed(4)}`} sub={`$${v.savings.cloud_saved_usd.toFixed(4)} saved by routing`} />
          <Stat label="Electricity" value={`฿${op.electricity_cost_thb.toFixed(4)}`} sub={`${v.savings.energy_avoided_pct.toFixed(0)}% avoided`} />
          <Stat label="Agent switches" value={num(v.savings.n_switches)} sub="hand-offs between agents" />
        </div>
        {v.intel.length > 0 && (
          <div className="table-wrap inset">
            <table className="t">
              <thead><tr><th>Impact band (FI)</th><th>Answered by</th><th className="r">Commands</th><th className="r">Share</th></tr></thead>
              <tbody>
                {v.intel.map((r) => (
                  <tr key={r.band + r.agent}>
                    <td className="mono">{r.band}</td>
                    <td><span className="agent" style={{ "--c": r.color } as React.CSSProperties}>{r.agent_label}</span></td>
                    <td className="r num">{r.commands}</td>
                    <td className="r num">{r.pct.toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </details>
  );
}

/* ── First run ─────────────────────────────────────────────────────────── */

function FirstRun({ v }: { v: SummaryView }) {
  return (
    <section className="panel panel-strong" style={{ padding: 28, maxWidth: 760 }}>
      <h2 style={{ fontSize: "1.25rem" }}>No attacker activity in this window</h2>
      <p className="muted" style={{ maxWidth: "62ch" }}>
        The dashboard fills in as soon as someone connects to the honeypot. Expose its SSH port
        (<code>honeypot.port</code> in <code>config.yaml</code>, 2223 by default), or try it yourself:
      </p>
      <pre className="term" style={{ padding: "12px 16px", margin: "12px 0", fontFamily: "var(--font-mono)", fontSize: "0.82rem" }}>ssh -p 2223 root@127.0.0.1</pre>
      {v.no_data && <p className="muted small">{num(v.no_data.total)} events stored in total; {num(v.no_data.ssh)} SSH connections.</p>}
      <div className="row" style={{ marginTop: 10 }}><WindowPicker /><span className="muted small">or widen the window</span></div>
    </section>
  );
}
