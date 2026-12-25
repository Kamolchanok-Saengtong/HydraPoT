"use client";
// Overview: does anything need a person right now, and what have attackers been
// doing. One dark band at the top is the place to look first: the worst open
// alert, the rest of the queue, and the live stream. Everything below it is
// context, sized by how often an analyst needs it.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useMemo, useRef, useState } from "react";
import { useAnalyst } from "@/components/AiWidget";
import { ActivityChart, Segments, ShareBar, Spark, type ActivityPoint } from "@/components/charts";
import Plot, { type Figure } from "@/components/Plot";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Fresh, PageHead, Panel, Severity, Skeleton, Stat, Tactic, WindowPicker, useNow } from "@/components/ui";
import type { CSSProperties } from "react";
import { useSince } from "./providers";
import { api } from "@/lib/api";
import { AGENT_COLOR, agentLabel, ago, compact, duration, num, parseTs, tacticColor, tacticRank } from "@/lib/format";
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
          <Situation v={v} onSource={drill.openSource} onSession={drill.openSession} />
          <KeyNumbers v={v} />

          <div className="grid g-main" style={{ marginTop: 16 }}>
            <Panel title="Activity" dot={COL.amber} aside="commands per interval · dashed line: login attempts">
              <ActivityChart data={timeline(v)} height={260} />
            </Panel>
            <Panel title="How far they got" dot={tacticColor("Impact")} aside={<Link href="/mitre/">ATT&CK matrix →</Link>}>
              <Progression v={v} />
            </Panel>
          </div>

          <SessionQueue sessions={v.overview.sessions} total={v.overview.sessions_total ?? v.overview.sessions.length} onOpen={drill.openSession} />

          <div className="section">
            <div className="section-head"><div><h2>Where it comes from, and what it left</h2><p>Click a source, technique or indicator type for the evidence.</p></div></div>
            <div className="grid g-main">
              {/* Always the map: an empty world with a reason says more than a
                  panel that silently becomes something else. */}
              <Panel title="Origin" dot={COL.red} aside={v.map.geolocated > 0 ? `${num(v.map.geolocated)} geolocated source${v.map.geolocated === 1 ? "" : "s"}` : "no source placed yet"}>
                <div className="map-wrap">
                  <Plot figure={originMap(v)} geo height={340} />
                  {v.map.geolocated === 0 && v.map.message && <p className="map-note">{v.map.message}</p>}
                </div>
              </Panel>
              <div className="stack">
                <Panel title="Top sources" dot={COL.amber} aside="by commands">
                  <Bars mono rows={v.overview.source_ips.slice().sort((a, b) => b.commands - a.commands)
                    .map((s) => ({ label: s.src_ip, n: s.commands, key: s.src_ip, title: `${s.sessions} sessions, last seen ${s.last_seen}` }))}
                    onPick={drill.openSource} limit={6} />
                </Panel>
                <Panel title="Indicators" dot={COL.orange} aside={<Link href="/intel/">Threat Intel →</Link>}><IndicatorBars v={v} /></Panel>
              </div>
            </div>
            <div style={{ marginTop: 16 }}>
              <Panel title="Top techniques" dot={COL.amber} aside="click for sessions"><TechniqueBars v={v} /></Panel>
            </div>
          </div>

          <div className="section">
            <div className="section-head"><div><h2>Getting in</h2><p>Connections, login attempts and what happened once inside.</p></div></div>
            <div className="grid g-3">
              <Panel title="Login funnel" dot={COL.amber}><Funnel v={v} /></Panel>
              <Panel title="Credentials tried" dot={COL.violet} aside={v.auth ? `${num(v.auth.unique)} unique pairs` : undefined}><Credentials v={v} /></Panel>
              <Panel title="Session length" dot={COL.blue}><SessionShape v={v} /></Panel>
            </div>
          </div>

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
// Severity on the dark band: lighter than the paper tokens, same hues.
const SEV_ON_DARK: Record<string, string> = { critical: "#FF7468", high: "#FF9F5A", medium: "#F6CF5C", low: "#8FB7E8", info: "#C9BFAE", unrated: "#C9BFAE" };
const COL = { amber: "#F5B21B", red: "#C8261B", orange: "#C45A0A", blue: "#3A6FD8", violet: "#7155D1", teal: "#1F8A86", green: "#12733A" };

/** The one place to look first: what needs a person, and what is happening now. */
function Situation({ v, onSource, onSession }: { v: SummaryView; onSource: (ip: string) => void; onSession: (id: string) => void }) {
  const { since } = useSince();
  const qc = useQueryClient();
  const ack = useMutation({
    mutationFn: (a: Alert) => api.setAlertState(a.alert_key, "acknowledged", a.instance),
    onSuccess: () => qc.invalidateQueries(),
  });
  const open = v.alerts.open;
  const total = open.length + v.alerts.more;
  const worst = open[0];
  const sev = (worst?.severity ?? "unrated").toLowerCase();
  const tone = worst ? SEV_ON_DARK[sev] ?? SEV_ON_DARK.unrated : "#74DCA4";
  const sevCounts = v.alerts.by_severity
    ?? Object.fromEntries(SEV_ORDER.map((s) => [s, open.filter((a) => (a.severity ?? "unrated").toLowerCase() === s).length]));
  const bySev = SEV_ORDER.map((s) => [s, sevCounts[s] ?? 0] as const).filter(([, n]) => n);
  const rest = open.slice(1, 5);
  const a = v.overview.activity;

  return (
    <section className={`situation${worst ? " alarm" : ""}`} style={{ "--tone": tone } as CSSProperties} aria-label="Situation">
      <div className="sit-main">
        <div className="sit-kicker"><i aria-hidden /> {worst ? "Needs you now" : "Situation"} · {WINDOW_TEXT[since]}</div>
        {worst ? (
          <>
            <h2 className="sit-title"><em title={num(total)}>{compact(total)}</em> open alert{total === 1 ? "" : "s"}
              <span className="sit-chips">{bySev.map(([s, n]) => <span key={s} className={`sev sev-${s}`}>{num(n)} {s}</span>)}</span>
            </h2>
            <article className="feature">
              <div className="feature-top"><Severity value={worst.severity} /><span className="feature-tag">Start here: highest severity</span><span className="feature-when">last activity {ago(worst.last_seen)}</span></div>
              <h3><Link href={`/investigate/?alert=${encodeURIComponent(worst.alert_key)}`}>{worst.title ?? worst.alert_rule}</Link></h3>
              <div className="feature-meta">
                <span><b>{num(worst.distinct_sources ?? 1)}</b> source{worst.distinct_sources === 1 ? "" : "s"}</span>
                <span><b>{num(worst.member_count ?? 1)}</b> session{worst.member_count === 1 ? "" : "s"}</span>
                {worst.link_value && <span>linked by {worst.link_type ?? "key"} <code>{worst.link_value}</code></span>}
                {worst.alert_rule && <span className="mono">{worst.alert_rule}</span>}
              </div>
              <div className="feature-acts">
                <Link className="btn" href={`/investigate/?alert=${encodeURIComponent(worst.alert_key)}`}>Investigate →</Link>
                {worst.state === "new"
                  ? <button className="btn btn-ghost" disabled={ack.isPending} onClick={() => ack.mutate(worst)}>Acknowledge</button>
                  : <span className="feature-acked">acknowledged{worst.acknowledged_by ? ` by ${worst.acknowledged_by}` : ""}</span>}
              </div>
            </article>
            {rest.length > 0 && (
              <div className="sit-list">
                {rest.map((r) => (
                  <Link key={r.alert_key} className={`sit-row${r.state === "acknowledged" ? " acked" : ""}`} href={`/investigate/?alert=${encodeURIComponent(r.alert_key)}`}>
                    <Severity value={r.severity} />
                    <span className="t">{r.title ?? r.alert_rule}
                      <small>{num(r.distinct_sources ?? 1)} source{r.distinct_sources === 1 ? "" : "s"} · {num(r.member_count ?? 1)} session{r.member_count === 1 ? "" : "s"}{r.link_value ? ` · ${r.link_type ?? "key"} ${r.link_value.length > 18 ? r.link_value.slice(0, 16) + "…" : r.link_value}` : ""}</small>
                    </span>
                    <span className="w">{ago(r.last_seen)}</span>
                  </Link>
                ))}
              </div>
            )}
            <div className="sit-foot">
              <span>{total > 1 + rest.length ? `and ${num(total - 1 - rest.length)} more, worst first` : "Worst first"}</span>
              <Link href="/investigate/">All alerts in Investigation →</Link>
            </div>
          </>
        ) : (
          <>
            <h2 className="sit-title"><em>All quiet.</em> Nothing needs you.</h2>
            <p className="sit-sub">
              {num(a.command_count)} commands from {num(a.distinct_src_ips)} source{a.distinct_src_ips === 1 ? "" : "s"} {WINDOW_TEXT[since]}, and none of them opened an alert.
              New alerts land here, and pop up on every page, the moment a detection fires.
            </p>
            <Spotlight sessions={v.overview.sessions} onSession={onSession} onSource={onSource} />
            <div className="sit-calm-stats">
              <div><b>{num(a.active_sessions)}</b><span>sessions active now</span></div>
              <div><b>{num(v.high_impact)}</b><span>high-impact commands</span></div>
              <div><b>{num(v.overview.mitre.techniques.length)}</b><span>techniques seen</span></div>
            </div>
          </>
        )}
      </div>
      <Ticker onSource={onSource} onSession={onSession} />
    </section>
  );
}

/** With nothing alerting, the band still points somewhere: the session that
 *  got furthest along the kill chain, its steps in ATT&CK order. */
function Spotlight({ sessions, onSession, onSource }: {
  sessions: OverviewSession[]; onSession: (id: string) => void; onSource: (ip: string) => void;
}) {
  const top = sessions.slice().sort((x, y) =>
    (y.tactic_count - x.tactic_count) || (y.technique_count - x.technique_count) || (y.commands - x.commands))[0];
  if (!top || top.tactic_count === 0) return null;
  const steps = top.tactics.slice().sort((x, y) => tacticRank(x) - tacticRank(y));
  const mins = Math.max(0, ((parseTs(top.last_seen)?.getTime() ?? 0) - (parseTs(top.first_seen)?.getTime() ?? 0)) / 60000);
  return (
    <article className="spot">
      <div className="spot-head">
        <span className="spot-k">Worth a look</span>
        <span className="muted-dark">furthest along the kill chain · last seen {ago(top.last_seen)}</span>
      </div>
      <ol className="spot-chain" aria-label="Tactics in this session, in ATT&CK order">
        {steps.map((t, i) => (
          <li key={t} style={{ "--c": tacticColor(t), animationDelay: `${120 + i * 90}ms` } as React.CSSProperties}>{t}</li>
        ))}
      </ol>
      <div className="spot-meta">
        <span><b>{num(top.commands)}</b> commands</span>
        <span><b>{top.technique_count}</b> technique{top.technique_count === 1 ? "" : "s"}</span>
        <span><b>{mins < 1 ? "<1" : Math.round(mins)}</b> min</span>
        <button className="spot-ip mono" onClick={() => onSource(top.src_ip)} title="Everything from this source">{top.src_ip}</button>
      </div>
      <div className="feature-acts">
        <button className="btn" onClick={() => onSession(top.session_id)}>Open the session →</button>
        <Link className="btn btn-ghost" href={`/mitre/`}>See it on the ATT&CK matrix</Link>
      </div>
    </article>
  );
}

type TickRow = { key: string; at: string; ip: string; cmd: string; session?: string; login: boolean; fresh: boolean };

/** The last commands, newest on top: the live socket on top of the stored backlog. */
function Ticker({ onSource, onSession }: { onSource: (ip: string) => void; onSession: (id: string) => void }) {
  const { since } = useSince();
  const { commands, state, paused, skipped } = useLive();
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
    <section className="ticker embed" aria-label="Latest attacker commands">
      <div className="ticker-head">
        <span className="row" style={{ gap: 8 }}><i className={`live-dot${state === "live" ? " on" : ""}`} aria-hidden /><b>Live commands</b> <span className="muted-dark">{state === "live" ? (paused ? "page refresh paused" : "streaming") : "reconnecting…"}</span>{skipped > 0 && <span className="term-warn" title="The attack rate outran the live stream; every command is still stored.">{skipped.toLocaleString("en-US")} not streamed</span>}</span>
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

function VizStat({ label, value, sub, href, tone, children }: {
  label: string; value: number | React.ReactNode; sub?: React.ReactNode; href: string; tone?: string; children?: React.ReactNode;
}) {
  return (
    <Link className="stat stat-viz" href={href}>
      <span className="stat-l">{label}</span>
      <span className="stat-v" style={tone ? { color: tone } : undefined} title={typeof value === "number" ? num(value) : undefined}>{typeof value === "number" ? compact(value) : value}</span>
      <span className="stat-viz-v">{children}</span>
      {sub != null && <span className="stat-s">{sub}</span>}
    </Link>
  );
}

const SOURCE_SHADES = ["#C45A0A", "#E0702A", "#F5B21B", "#F6CF5C", "#FBEFC9"];
const IOC_SHADES = ["#C45A0A", "#E25A45", "#F5B21B", "#B5419F", "#3A6FD8", "#1F8A86", "#6F685C"];

function KeyNumbers({ v }: { v: SummaryView }) {
  const a = v.overview.activity;
  const tl = v.overview.timeline;
  const srcs = v.overview.source_ips.slice().sort((x, y) => y.commands - x.commands);
  const tactics = Object.entries(v.overview.mitre.tactics).sort((x, y) => tacticRank(x[0]) - tacticRank(y[0]));
  const iocs = Object.entries(v.overview.iocs.by_type).sort((x, y) => y[1] - x[1]);
  const hiPct = a.command_count ? (v.high_impact / a.command_count) * 100 : 0;
  return (
    <div className="stats stats-big" aria-label="Key numbers">
      <VizStat label="Commands" value={a.command_count} sub={`${compact(v.overview.mitre.coverage.tagged)} mapped to ATT&CK`} href="/live/">
        <Spark values={tl.map((b) => b.commands)} color={COL.amber} label="Commands over the window" />
      </VizStat>
      <VizStat label="Sessions" value={a.session_count} sub={a.active_sessions ? `${compact(a.active_sessions)} active now` : "none active now"} href="/investigate/">
        <Spark values={tl.map((b) => b.sessions)} color={COL.blue} label="Sessions over the window" />
      </VizStat>
      <VizStat label="Source IPs" value={a.distinct_src_ips} sub={srcs[0] ? `top source sent ${Math.round((srcs[0].commands / Math.max(1, a.command_count)) * 100)}%` : `${num(v.overview.funnel.connections)} connections`} href="/intel/">
        <Segments parts={[...srcs.slice(0, 4).map((x, i) => ({ label: x.src_ip, n: x.commands, color: SOURCE_SHADES[i] })),
          { label: "others", n: Math.max(0, a.command_count - srcs.slice(0, 4).reduce((t, x) => t + x.commands, 0)), color: SOURCE_SHADES[4] }]} />
      </VizStat>
      <VizStat label="High-impact" value={v.high_impact} tone={v.high_impact ? COL.red : undefined} sub={`${hiPct.toFixed(0)}% of commands`} href="/live/">
        <Segments parts={[{ label: "high-impact", n: v.high_impact, color: COL.red }, { label: "other commands", n: Math.max(0, a.command_count - v.high_impact), color: "#F8F1DE" }]} />
      </VizStat>
      <VizStat label="Techniques" value={v.overview.mitre.techniques.length} sub={`${tactics.length} tactics, early to late`} href="/mitre/">
        <Segments parts={tactics.map(([t, n]) => ({ label: t, n, color: tacticColor(t) }))} />
      </VizStat>
      <VizStat label="Indicators" value={v.overview.iocs.distinct_total} sub={v.overview.iocs.compared ? `${v.overview.iocs.new_vs_prev} new vs previous window` : "unique values"} href="/intel/">
        <Segments parts={iocs.map(([t, n], i) => ({ label: IOC_LABEL[t] ?? t, n, color: IOC_SHADES[i % IOC_SHADES.length] }))} />
      </VizStat>
    </div>
  );
}

/** ATT&CK tactics in kill-chain order, coloured cool (early) to hot (late). */
function Progression({ v }: { v: SummaryView }) {
  const rows = Object.entries(v.overview.mitre.tactics).sort((a, b) => tacticRank(a[0]) - tacticRank(b[0]));
  if (!rows.length) return <Empty>No command mapped to an ATT&CK tactic yet.</Empty>;
  const deepest = rows[rows.length - 1][0];
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return (
    <div className="prog">
      <div className="prog-deepest" style={{ "--c": tacticColor(deepest) } as CSSProperties}>
        <span>Deepest stage reached</span><b>{deepest}</b>
      </div>
      <ol className="prog-steps">
        {rows.map(([t, n]) => (
          <li key={t}>
            <Link href={`/mitre/`} className="prog-step">
              <span className="prog-name">{t}</span>
              <span className="prog-bar"><span style={{ width: `${Math.max(6, (n / max) * 100)}%`, background: tacticColor(t) }} /></span>
              <span className="prog-n">{n}</span>
            </Link>
          </li>
        ))}
      </ol>
      <p className="muted small" style={{ margin: "10px 0 0" }}>{v.overview.mitre.coverage.tagged} of {v.overview.mitre.coverage.total} commands mapped to a technique.</p>
    </div>
  );
}

/* ── Sessions to look at first ─────────────────────────────────────────── */

type Rank = "impact" | "commands" | "recent";
const RANKS: [Rank, string][] = [["impact", "Most techniques"], ["commands", "Most commands"], ["recent", "Latest"]];

function SessionQueue({ sessions, total, onOpen }: { sessions: OverviewSession[]; total: number; onOpen: (id: string) => void }) {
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
            <button className="link-btn small" onClick={() => setAll(!all)}>{all ? "Show the top 8" : `Show the top ${sorted.length}`}</button>
            {total > sorted.length && <span className="muted small" style={{ marginLeft: 12 }}>of {num(total)} sessions in this window · <Link href="/investigate/">search them all in Investigation →</Link></span>}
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
      <LinkBars rows={rows.map(([t, n]) => ({ key: t, href: `/intel/?type=${encodeURIComponent(t)}`, label: IOC_LABEL[t] ?? t, n, color: IOC_SHADES[rows.findIndex((r) => r[0] === t) % IOC_SHADES.length] }))} />
      {v.overview.iocs.recurring > 0 && <p className="muted small" style={{ margin: "10px 0 0" }}>{v.overview.iocs.recurring} also seen in an earlier window.</p>}
    </>
  );
}

function Funnel({ v }: { v: SummaryView }) {
  const f = v.overview.funnel;
  const steps: [string, number, string][] = [
    ["TCP connections", f.connections, "#8a8175"],
    ["Login attempts", f.login_attempts, "#f5b21b"],
    ["Sessions with commands", v.overview.activity.session_count, "#C8261B"],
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
        {f.refused_capacity ? ` · ${num(f.refused_capacity)} refused at capacity` : ""}
        {f.refused_per_source ? ` · ${num(f.refused_per_source)} refused, too many from one address` : ""}.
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
      <Bars rows={Object.entries(s.duration_bands).map(([label, n], i) => ({ label, n, color: ["#8FB7E8", "#3A6FD8", "#5662DB", "#7155D1"][i % 4] }))} />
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
  const nd = v.no_data;
  const port = nd?.port ?? 2223;
  const emptyMap = { ...v, map: { countries: [], geolocated: 0, message: null } } as SummaryView;
  return (
    <div className="grid g-main">
      <section className="panel panel-strong" style={{ padding: 28 }}>
        <h2 style={{ fontSize: "1.25rem" }}>{v.empty_window ? "Nothing in this window" : "No attacker activity yet"}</h2>
        {nd && nd.hidden > 0 && (
          <div className="note" style={{ margin: "10px 0 14px" }}>
            <b>{num(nd.hidden)} test command{nd.hidden === 1 ? "" : "s"}</b> from {nd.hidden_from.join(", ")} {nd.hidden === 1 ? "is" : "are"} stored
            but kept out of these numbers. These addresses are marked as test harness traffic, so a benchmark never looks like an attack.
          </div>
        )}
        <p className="muted" style={{ maxWidth: "62ch" }}>
          The dashboard fills in as soon as someone connects. Expose the honeypot's SSH port
          (<code>honeypot.port</code> in <code>config.yaml</code>, {port} here), or try it yourself:
        </p>
        <pre className="term" style={{ padding: "12px 16px", margin: "12px 0", fontFamily: "var(--font-mono)", fontSize: "0.82rem" }}>{`ssh -p ${port} root@127.0.0.1`}</pre>
        <div className="row" style={{ marginTop: 10 }}><WindowPicker /><span className="muted small">or widen the window</span></div>
      </section>
      <Panel title="Origin" dot={COL.red} aside="no source placed yet">
        <div className="map-wrap">
          <Plot figure={originMap(emptyMap)} geo height={300} />
          <p className="map-note">Countries shade here as attackers connect, darker for more commands.</p>
        </div>
      </Panel>
    </div>
  );
}
