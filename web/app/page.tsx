"use client";
// Summary: the whole sensor at a glance. Refreshes on its own as commands arrive
// (lib/live.tsx invalidates "overview" when the WebSocket reports activity).
import { useQuery } from "@tanstack/react-query";
import { useSince } from "./providers";
import { ActivityChart, Donut } from "@/components/charts";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Loaded, Metric, PageHead, Panel, Tactic, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { agentColor, agentLabel, COLORS, FI_COLOR, FI_LABEL, hhmm, num, tacticColor, tacticRank } from "@/lib/format";
import { useLive } from "@/lib/live";

export default function SummaryPage() {
  const { since } = useSince();
  const overview = useQuery({ queryKey: ["overview", since], queryFn: () => api.overview(since) });
  const creds = useQuery({ queryKey: ["overview", "auth-top"], queryFn: () => api.authTop(8) });
  const { commands } = useLive();
  const { sheet, openSession, openSource } = useDrilldown();

  return (
    <>
      <PageHead title="Summary" sub="Attacker activity captured by this sensor">
        <WindowPicker />
      </PageHead>

      <Loaded q={overview}>
        {(o) => {
          const agents = Object.entries(o.operational?.agents_used ?? {}).map(([name, value]) => ({
            name: agentLabel(name), value, color: agentColor(name),
          }));
          const fi = Object.entries(o.operational?.fi_distribution ?? {})
            .map(([k, n]) => ({ label: `FI ${k} · ${FI_LABEL[+k] ?? ""}`, n, color: FI_COLOR[+k], key: k }))
            .sort((a, b) => +a.key - +b.key);
          const tactics = Object.entries(o.mitre.tactics)
            .map(([label, n]) => ({ label, n, color: tacticColor(label) }))
            .sort((a, b) => tacticRank(a.label) - tacticRank(b.label));
          const f = o.funnel;
          return (
            <>
              <div className="metrics">
                <Metric label="Sessions" value={num(o.activity.session_count)} sub={`${num(o.activity.active_sessions)} active now`} />
                <Metric label="Commands" value={num(o.activity.command_count)}
                  sub={`${num(o.mitre.coverage.tagged)} mapped to ATT&CK`} />
                <Metric label="Attacker sources" value={num(o.activity.distinct_src_ips)} />
                <Metric label="Login attempts" value={num(f.login_attempts)} sub={`${num(f.connections)} connections`} />
                <Metric label="Indicators" value={num(o.iocs?.distinct_total)}
                  sub={Object.entries(o.iocs?.by_type ?? {}).map(([k, v]) => `${k} ${v}`).join(" · ") || "none yet"} />
                <Metric label="Cloud cost" tone="good" value={`$${(o.operational?.cloud_cost_usd ?? 0).toFixed(4)}`}
                  sub={`electricity ฿${(o.operational?.electricity_cost_thb ?? 0).toFixed(4)}`} />
              </div>

              <div className="grid-main">
                <Panel title="Attack activity over time" note={`${o.window.bucket_seconds / 60}-minute buckets`}>
                  <ActivityChart
                    data={o.timeline.map((b) => ({ t: hhmm(b.bucket_start), commands: b.commands, logins: b.logins }))}
                    series={[
                      { key: "commands", label: "Commands", color: COLORS.orange },
                      { key: "logins", label: "Logins", color: COLORS.y400 },
                    ]}
                  />
                </Panel>
                <Panel title="Which agent answered" note={`avg ${Math.round(o.operational?.avg_latency_ms ?? 0)} ms`}>
                  <Donut data={agents} height={170} />
                </Panel>
              </div>

              <div className="grid-3" style={{ marginTop: 16 }}>
                <Panel title="Authentication funnel">
                  <Bars rows={[
                    { label: "Connections", n: f.connections, color: COLORS.y300 },
                    { label: "Login attempts", n: f.login_attempts, color: COLORS.y400 },
                    { label: "Accepted", n: f.login_success, color: COLORS.success },
                    { label: "Refused (capacity)", n: f.refused_capacity, color: COLORS.ink3 },
                  ]} />
                </Panel>
                <Panel title="Functional impact" note="per command">
                  <Bars rows={fi} />
                </Panel>
                <Panel title="ATT&CK tactics" note={`${tactics.length} observed`}>
                  <Bars rows={tactics} />
                </Panel>
              </div>

              <div className="grid-2" style={{ marginTop: 16 }}>
                <Panel title="Top attacker sources" note="select one for its sessions">
                  {o.source_ips.length ? (
                    <div className="table-wrap">
                      <table className="data">
                        <thead><tr><th>Source</th><th>Sessions</th><th>Commands</th><th>Tactics</th></tr></thead>
                        <tbody>
                          {o.source_ips.slice(0, 10).map((s) => (
                            <tr key={s.src_ip} className="clickable" onClick={() => openSource(s.src_ip)}>
                              <td className="mono">{s.src_ip}</td>
                              <td className="num">{num(s.sessions)}</td>
                              <td className="num">{num(s.commands)}</td>
                              <td><div className="chips">{s.tactics.slice(0, 3).map((t) => <Tactic key={t} name={t} />)}</div></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : <Empty>No sources in this window.</Empty>}
                </Panel>
                <Panel title="Credentials tried">
                  <Loaded q={creds} isEmpty={(c) => !c.usernames.length} empty="No login attempts yet.">
                    {(c) => (
                      <div className="grid-2">
                        <div><div className="metric-label">Usernames</div><Bars rows={c.usernames.map((u) => ({ label: u.label, n: u.n }))} /></div>
                        <div><div className="metric-label">Passwords</div><Bars rows={c.passwords.map((u) => ({ label: u.label, n: u.n }))} color={COLORS.orange} /></div>
                      </div>
                    )}
                  </Loaded>
                </Panel>
              </div>

              <div className="section">Sessions</div>
              {o.sessions.length ? (
                <div className="table-wrap">
                  <table className="data">
                    <thead><tr><th>Session</th><th>Source</th><th>Commands</th><th>Tactics</th><th>Last seen</th></tr></thead>
                    <tbody>
                      {o.sessions.slice(0, 25).map((s) => (
                        <tr key={s.session_id} className="clickable" onClick={() => openSession(s.session_id)}>
                          <td className="mono">{s.session_id}</td>
                          <td className="mono">{s.src_ip}</td>
                          <td className="num">{num(s.commands)}</td>
                          <td><div className="chips">{s.tactics.map((t) => <Tactic key={t} name={t} />)}</div></td>
                          <td className="mono">{s.last_seen}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : <Empty>No sessions captured yet. Try it yourself: <code>ssh -p 2223 root@localhost</code></Empty>}

              {commands.length > 0 && (
                <p className="muted mono" style={{ fontSize: "0.72rem", marginTop: 14 }}>
                  {commands.length} command(s) arrived live since this page opened; the numbers above include them.
                </p>
              )}
            </>
          );
        }}
      </Loaded>
      {sheet}
    </>
  );
}
