"use client";
// Drill-down panels: one attacker session, or one source address, in full.
// Reachable from any page through useDrilldown(); one panel at a time, and the
// panels link to each other (session -> its source -> its other sessions).
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useCallback, useState } from "react";
import { api } from "@/lib/api";
import { agentColor, agentLabel, duration, num } from "@/lib/format";
import { Agent, Empty, Fact, Fi, Loaded, Severity, Sheet, StateTag, Tactic } from "./ui";

function TermReplay({ s }: { s: import("@/lib/types").SessionDetail }) {
  return (
    <div className="term">
      <div className="term-bar">
        <i style={{ background: "#ff6b5f" }} /><i style={{ background: "#f5b21b" }} /><i style={{ background: "#3fc56b" }} />
        <span className="grow">{s.src_ip} · {s.command_count} commands</span>
        <span>{s.first_seen?.slice(0, 10)}</span>
      </div>
      <div className="term-body" style={{ maxHeight: 420 }}>
        {s.commands.length === 0 && <div className="term-empty">Logged in, typed nothing.</div>}
        {s.commands.map((c) => (
          <div key={c.sequence} className="term-line" style={{ gridTemplateColumns: "4.5rem minmax(0,1fr) auto" }}>
            <span className="ts">{c.timestamp?.slice(11, 19)}</span>
            <span className="cmd"><span className="term-prompt">$ </span>{c.command}</span>
            <span style={{ display: "inline-flex", gap: 8, alignItems: "baseline" }}>
              {c.technique_id && <span style={{ color: "#f6cf5c" }} title={c.technique ?? ""}>{c.technique_id}</span>}
              <span style={{ color: agentColor(c.operational?.agent) }} title={agentLabel(c.operational?.agent)}>●</span>
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SessionSheet({ id, onClose, onSource }: { id: string; onClose: () => void; onSource?: (ip: string) => void }) {
  const q = useQuery({ queryKey: ["session", id], queryFn: () => api.session(id) });
  return (
    <Sheet onClose={onClose} label={`Session ${id}`}>
      <div className="sheet-kicker">Attacker session</div>
      <h2 className="mono">{id}</h2>
      <Loaded q={q} h={300}>
        {(s) => (
          <>
            <div className="facts">
              <Fact label="Source">
                {onSource ? <button className="link-btn mono" onClick={() => onSource(s.src_ip)}>{s.src_ip}</button> : <span className="mono">{s.src_ip}</span>}
              </Fact>
              <Fact label="Commands">{num(s.command_count)}</Fact>
              <Fact label="Duration">{duration(s.duration_s)}</Fact>
              <Fact label="Started">{s.first_seen?.slice(5, 16)}</Fact>
              <Fact label="Highest impact"><Fi score={s.operational?.max_fi_score} /></Fact>
            </div>

            {s.alerts?.length > 0 && (
              <div className="sheet-section">
                <h3>Alerts on this session</h3>
                <div className="stack" style={{ gap: 6 }}>
                  {s.alerts.map((a) => (
                    <Link key={a.alert_key} className="alert-item panel" style={{ padding: "10px 12px" }} href={`/investigate/?alert=${encodeURIComponent(a.alert_key)}`}>
                      <Severity value={a.severity} /><span className="t">{a.title ?? a.alert_rule}</span><StateTag state={a.state} />
                    </Link>
                  ))}
                </div>
              </div>
            )}

            <div className="sheet-section">
              <h3>What they typed <small>● colour = agent that answered</small></h3>
              <TermReplay s={s} />
            </div>

            {s.mitre?.tactics?.length > 0 && (
              <div className="sheet-section">
                <h3>ATT&CK</h3>
                <div className="chips" style={{ marginBottom: 8 }}>{s.mitre.tactics.map((t) => <Tactic key={t} name={t} />)}</div>
                <div className="chips">
                  {s.mitre.techniques.map((t) => (
                    <Link key={t.technique_id} className="chip" href={`/mitre/?t=${encodeURIComponent(t.technique_id)}`} title={t.tactic}>
                      <span className="tech">{t.technique_id}</span> {t.name}
                    </Link>
                  ))}
                </div>
              </div>
            )}

            {s.detections.length > 0 && (
              <div className="sheet-section">
                <h3>Detections</h3>
                <div className="stack" style={{ gap: 8 }}>
                  {s.detections.map((d) => (
                    <div key={d.detection_id} className="fact" style={{ border: "1.5px solid var(--line-strong)", borderRadius: 9 }}>
                      <div className="row" style={{ gap: 8 }}>
                        <Severity value={d.severity} /> <b>{d.title}</b>
                        <span className="muted mono small" style={{ marginLeft: "auto" }}>{d.detection_rule}</span>
                      </div>
                      <div className="muted small" style={{ marginTop: 4 }}>{d.reason}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="sheet-section">
              <h3>Indicators</h3>
              {s.iocs.length ? (
                <div className="chips">{s.iocs.map((i) => <span key={i.type + i.value} className="chip"><span className="muted">{i.type}</span> <span className="mono wrap-any">{i.value}</span></span>)}</div>
              ) : <Empty>No indicators extracted from this session.</Empty>}
            </div>

            <div className="sheet-section">
              <h3>Who answered</h3>
              <div className="chips">
                {Object.entries(s.operational?.agents_used ?? {}).map(([a, n]) => (
                  <span key={a} className="chip"><Agent name={a} /> <b className="num">{n}</b></span>
                ))}
                {s.operational && <span className="chip">avg {Math.round(s.operational.avg_latency_ms)} ms</span>}
              </div>
            </div>
          </>
        )}
      </Loaded>
    </Sheet>
  );
}

export function SourceSheet({ ip, onClose, onSession }: { ip: string; onClose: () => void; onSession: (id: string) => void }) {
  const q = useQuery({ queryKey: ["source", ip], queryFn: () => api.source(ip) });
  return (
    <Sheet onClose={onClose} label={`Source ${ip}`}>
      <div className="sheet-kicker">Source address</div>
      <h2 className="mono">{ip}</h2>
      <Loaded q={q} h={260}>
        {(s) => (
          <>
            <div className="facts">
              {Object.entries(s.summary).map(([k, v]) => <Fact key={k} label={k.replace(/_/g, " ")}>{String(v ?? "—")}</Fact>)}
            </div>
            {s.note && <p className="muted small">{s.note}</p>}
            {s.tactics.length > 0 && <div className="chips">{s.tactics.map((t) => <Tactic key={t} name={t} />)}</div>}
            <div className="sheet-section">
              <h3>Sessions <small>click to open</small></h3>
              <div className="table-wrap inset">
                <table className="t">
                  <thead><tr><th>Session</th><th className="r">Commands</th><th>Started</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {s.sessions.map((x) => (
                      <tr key={x.session_id} className="click" tabIndex={0} onClick={() => onSession(x.session_id)}
                        onKeyDown={(e) => e.key === "Enter" && onSession(x.session_id)}>
                        <td className="id">{x.session_id}</td>
                        <td className="r num">{x.commands}</td>
                        <td className="nowrap">{x.first_seen?.slice(5, 16)}</td>
                        <td className="nowrap">{x.last_seen?.slice(5, 16)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            {s.iocs.length > 0 && (
              <div className="sheet-section">
                <h3>Indicators</h3>
                <div className="chips">{s.iocs.map((i) => <span key={i.type + i.value} className="chip"><span className="muted">{i.type}</span> <span className="mono wrap-any">{i.value}</span></span>)}</div>
              </div>
            )}
          </>
        )}
      </Loaded>
    </Sheet>
  );
}

/** Open a session or a source from anywhere on a page; one sheet at a time. */
export function useDrilldown() {
  const [open, setOpen] = useState<{ kind: "session" | "source"; id: string } | null>(null);
  const close = useCallback(() => setOpen(null), []);
  const sheet = open?.kind === "session" ? (
    <SessionSheet key={open.id} id={open.id} onClose={close} onSource={(ip) => setOpen({ kind: "source", id: ip })} />
  ) : open?.kind === "source" ? (
    <SourceSheet key={open.id} ip={open.id} onClose={close} onSession={(id) => setOpen({ kind: "session", id })} />
  ) : null;
  return {
    sheet,
    openSession: useCallback((id: string) => setOpen({ kind: "session", id }), []),
    openSource: useCallback((ip: string) => setOpen({ kind: "source", id: ip }), []),
  };
}
