"use client";
// One attacker session in full: who, how long, what they typed, which agent
// answered each command, ATT&CK mapping, indicators and detections.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/lib/api";
import { duration, num } from "@/lib/format";
import { Agent, Empty, Fact, Fi, Loaded, Severity, Sheet, Tactic } from "./ui";

export function SessionSheet({ id, onClose, onSource }: { id: string; onClose: () => void; onSource?: (ip: string) => void }) {
  const q = useQuery({ queryKey: ["session", id], queryFn: () => api.session(id) });
  return (
    <Sheet onClose={onClose} label={`Session ${id}`}>
      <div className="mono muted" style={{ fontSize: "0.72rem" }}>SESSION</div>
      <h2 style={{ fontSize: "1.3rem", paddingRight: 48 }} className="mono">{id}</h2>
      <Loaded q={q}>
        {(s) => (
          <>
            <div className="facts">
              <Fact label="Source">
                {onSource ? <button className="chip" onClick={() => onSource(s.src_ip)}>{s.src_ip}</button> : s.src_ip}
              </Fact>
              <Fact label="Commands">{num(s.command_count)}</Fact>
              <Fact label="Duration">{duration(s.duration_s)}</Fact>
              <Fact label="First seen">{s.first_seen}</Fact>
              <Fact label="Peak FI"><Fi score={s.operational?.max_fi_score} /></Fact>
              <Fact label="Avg latency">{s.operational ? `${Math.round(s.operational.avg_latency_ms)} ms` : "—"}</Fact>
            </div>

            {s.mitre?.tactics?.length > 0 && (
              <>
                <div className="section">ATT&CK</div>
                <div className="chips" style={{ marginBottom: 8 }}>{s.mitre.tactics.map((t) => <Tactic key={t} name={t} />)}</div>
                <div className="chips">
                  {s.mitre.techniques.map((t) => (
                    <a key={t.technique_id} className="chip" href={t.url} target="_blank" rel="noreferrer" title={t.name}>
                      {t.technique_id} · {t.name}
                    </a>
                  ))}
                </div>
              </>
            )}

            <div className="section">Agents</div>
            <div className="chips">
              {Object.entries(s.operational?.agents_used ?? {}).map(([a, n]) => (
                <span key={a} className="chip"><Agent name={a} /> × {n}</span>
              ))}
            </div>

            <div className="section">Commands</div>
            {s.commands.length ? (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>#</th><th>Time</th><th>Command</th><th>FI</th><th>Agent</th><th>Technique</th></tr></thead>
                  <tbody>
                    {s.commands.map((c) => (
                      <tr key={c.sequence}>
                        <td className="num">{c.sequence}</td>
                        <td className="mono" style={{ whiteSpace: "nowrap" }}>{c.timestamp?.slice(11)}</td>
                        <td className="cmd">{c.command}</td>
                        <td><Fi score={c.operational?.fi_score} /></td>
                        <td style={{ whiteSpace: "nowrap" }}><Agent name={c.operational?.agent} /></td>
                        <td className="mono">{c.technique_id ?? ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty>No commands recorded.</Empty>}

            <div className="section">Indicators</div>
            {s.iocs.length ? (
              <div className="chips">{s.iocs.map((i) => <span key={i.type + i.value} className="chip" title={i.type}>{i.type}: {i.value}</span>)}</div>
            ) : <Empty>No indicators extracted.</Empty>}

            <div className="section">Detections</div>
            {s.detections.length ? (
              <div className="stack" style={{ gap: 8 }}>
                {s.detections.map((d) => (
                  <div key={d.detection_id} className="fact">
                    <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <Severity value={d.severity} /> <strong style={{ fontSize: "0.86rem" }}>{d.title}</strong>
                      <span className="muted mono" style={{ marginLeft: "auto", fontSize: "0.66rem" }}>{d.bucket}</span>
                    </div>
                    <div className="muted" style={{ fontSize: "0.78rem", marginTop: 4 }}>{d.reason}</div>
                  </div>
                ))}
              </div>
            ) : <Empty>No detections for this session.</Empty>}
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
      <div className="mono muted" style={{ fontSize: "0.72rem" }}>SOURCE ADDRESS</div>
      <h2 style={{ fontSize: "1.3rem" }} className="mono">{ip}</h2>
      <Loaded q={q}>
        {(s) => (
          <>
            <div className="facts">
              {Object.entries(s.summary).map(([k, v]) => <Fact key={k} label={k.replace(/_/g, " ")}>{String(v ?? "—")}</Fact>)}
            </div>
            <p className="muted" style={{ fontSize: "0.8rem" }}>{s.note}</p>
            {s.tactics.length > 0 && <div className="chips">{s.tactics.map((t) => <Tactic key={t} name={t} />)}</div>}
            <div className="section">Sessions</div>
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Session</th><th>Commands</th><th>First seen</th><th>Last seen</th></tr></thead>
                <tbody>
                  {s.sessions.map((x) => (
                    <tr key={x.session_id} className="clickable" onClick={() => onSession(x.session_id)}>
                      <td className="mono">{x.session_id}</td>
                      <td className="num">{x.commands}</td>
                      <td className="mono">{x.first_seen}</td>
                      <td className="mono">{x.last_seen}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Loaded>
    </Sheet>
  );
}

/** Open a session or a source from anywhere on a page; one sheet at a time. */
export function useDrilldown() {
  const [open, setOpen] = useState<{ kind: "session" | "source"; id: string } | null>(null);
  const sheet = open?.kind === "session" ? (
    <SessionSheet id={open.id} onClose={() => setOpen(null)} onSource={(ip) => setOpen({ kind: "source", id: ip })} />
  ) : open?.kind === "source" ? (
    <SourceSheet ip={open.id} onClose={() => setOpen(null)} onSession={(id) => setOpen({ kind: "session", id })} />
  ) : null;
  return {
    sheet,
    openSession: (id: string) => setOpen({ kind: "session", id }),
    openSource: (ip: string) => setOpen({ kind: "source", id: ip }),
  };
}
