"use client";
// Investigation: what the detection engine surfaced, worst first, with the
// alert lifecycle (acknowledge / close / reopen) the analyst drives.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useSince } from "../providers";
import { useDrilldown } from "@/components/SessionSheet";
import { Empty, Fact, Loaded, Metric, PageHead, Panel, Severity, Sheet, Tactic, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { num, SEVERITIES } from "@/lib/format";
import type { InvestigationItem } from "@/lib/types";

const STATE_LABEL: Record<string, string> = { new: "NEW", acknowledged: "ACK", closed: "CLOSED" };

export default function InvestigatePage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["investigation", since], queryFn: () => api.investigation(since) });
  const [sev, setSev] = useState<string>("all");
  const [text, setText] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const { sheet, openSession } = useDrilldown();

  const items = useMemo(() => (q.data?.queue ?? []).filter((v) =>
    (sev === "all" || (v.severity ?? "unrated") === sev) &&
    (!text || `${v.title} ${v.statement} ${v.src_ips.join(" ")} ${v.technique_ids.join(" ")}`.toLowerCase().includes(text.toLowerCase())),
  ), [q.data, sev, text]);
  const current = q.data?.queue.find((v) => v.key === open) ?? null;

  return (
    <>
      <PageHead title="Investigation" sub="Detections the engine surfaced, worst first"><WindowPicker /></PageHead>
      <Loaded q={q}>
        {(iv) => {
          const s = iv.summary as Record<string, number>;
          const bySev = (iv.summary.by_severity ?? {}) as Record<string, number>;
          return (
            <>
              <div className="metrics">
                <Metric label="Detections" value={num(s.detections)} sub={`${num(s.suppressed)} suppressed`} />
                <Metric label="Open alerts" value={num(s.alerts_open)} tone={s.alerts_open ? "alarm" : undefined} />
                <Metric label="Sessions involved" value={num(s.sessions)} sub={`of ${num(s.window_sessions)} in window`} />
                <Metric label="Techniques" value={num(s.techniques)} sub={`${num(s.tactics)} tactics`} />
                <Metric label="Relationships" value={num(s.relationships)} sub={`${num(s.unmatched)} unmatched`} />
              </div>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", margin: "4px 0 14px" }}>
                <div className="seg" role="group" aria-label="Severity">
                  <button aria-pressed={sev === "all"} onClick={() => setSev("all")}>All {num(iv.queue.length)}</button>
                  {[...SEVERITIES, "unrated"].filter((k) => bySev[k]).map((k) => (
                    <button key={k} aria-pressed={sev === k} onClick={() => setSev(k)}>{k} {bySev[k]}</button>
                  ))}
                </div>
                <input className="input" style={{ maxWidth: 280 }} placeholder="Search title, IP, technique"
                  value={text} onChange={(e) => setText(e.target.value)} aria-label="Search detections" />
              </div>
              {items.length === 0 ? (
                <Empty>{iv.queue.length ? "Nothing matches. Clear the filter or search." :
                  "No detections in this window. Nothing met a rule in detection_rules.yml."}</Empty>
              ) : (
                <div className="table-wrap">
                  <table className="data">
                    <thead><tr><th>Severity</th><th>Finding</th><th>Sessions</th><th>Sources</th><th>Tactics</th><th>Alert</th><th>Last seen</th></tr></thead>
                    <tbody>
                      {items.map((v) => (
                        <tr key={v.key} className="clickable" onClick={() => setOpen(v.key)}>
                          <td><Severity value={v.severity} /></td>
                          <td><strong>{v.title}</strong><div className="muted" style={{ fontSize: "0.76rem" }}>{v.statement}</div></td>
                          <td className="num">{v.member_count}</td>
                          <td className="mono">{v.src_ips.slice(0, 2).join(", ")}{v.src_ips.length > 2 ? ` +${v.src_ips.length - 2}` : ""}</td>
                          <td><div className="chips">{v.tactics.slice(0, 3).map((t) => <Tactic key={t} name={t} />)}</div></td>
                          <td>{v.alert ? <span className="chip">{STATE_LABEL[v.alert.state] ?? v.alert.state}</span> : <span className="muted">—</span>}</td>
                          <td className="mono">{v.last_seen ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          );
        }}
      </Loaded>
      {current && <Detail item={current} onClose={() => setOpen(null)} onSession={openSession} />}
      {sheet}
    </>
  );
}

function Detail({ item: v, onClose, onSession }: { item: InvestigationItem; onClose: () => void; onSession: (id: string) => void }) {
  const qc = useQueryClient();
  const change = useMutation({
    mutationFn: (state: "new" | "acknowledged" | "closed") => api.setAlertState(v.key, state, v.alert?.instance ?? "default"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["investigation"] }),
  });
  const a = v.alert;
  return (
    <Sheet onClose={onClose} label={v.title}>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}><Severity value={v.severity} />
        <span className="mono muted" style={{ fontSize: "0.7rem" }}>{v.rule_id ?? "unclassified"}</span></div>
      <h2 style={{ fontSize: "1.25rem", margin: "8px 48px 4px 0" }}>{v.title}</h2>
      <p style={{ fontSize: "0.88rem", margin: "4px 0" }}>{v.statement}</p>
      {v.why && <p className="muted" style={{ fontSize: "0.82rem" }}>{v.why}</p>}

      <Panel title="Alert" note={a ? `${a.state}${a.acknowledged_by ? ` · by ${a.acknowledged_by}` : ""}` : "not raised"}>
        {a ? (
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {a.state !== "acknowledged" && a.state !== "closed" &&
              <button className="btn" disabled={change.isPending} onClick={() => change.mutate("acknowledged")}>Acknowledge</button>}
            {a.state !== "closed" &&
              <button className="btn btn-ghost" disabled={change.isPending} onClick={() => change.mutate("closed")}>Close</button>}
            {a.state !== "new" &&
              <button className="btn btn-ghost" disabled={change.isPending} onClick={() => change.mutate("new")}>Reopen</button>}
            {change.isError && <span className="error" style={{ fontSize: "0.8rem" }}>{change.error.message}</span>}
          </div>
        ) : <div className="muted" style={{ fontSize: "0.82rem" }}>No alert: this detection did not meet any rule in alert_rules.yml.</div>}
      </Panel>

      <div className="facts">
        <Fact label="Sessions">{v.member_count}</Fact>
        <Fact label="Sources">{v.distinct_sources}</Fact>
        <Fact label="Commands">{v.command_count ?? "Not available"}</Fact>
        <Fact label="First seen">{v.first_seen ?? "—"}</Fact>
        <Fact label="Last seen">{v.last_seen ?? "—"}</Fact>
        <Fact label="Link">{v.link_type}</Fact>
      </div>

      {v.techniques.length > 0 && (
        <>
          <div className="section">ATT&CK story</div>
          <div className="chips" style={{ marginBottom: 8 }}>{v.tactics.map((t) => <Tactic key={t} name={t} />)}</div>
          <div className="chips">{v.techniques.map((t) => (
            <a key={t.id} className="chip" href={t.url} target="_blank" rel="noreferrer">{t.id} · {t.name}</a>))}</div>
        </>
      )}

      <div className="section">Sessions</div>
      <div className="chips">{v.member_ids.map((id) => (
        <button key={id} className="chip" onClick={() => onSession(id)}>{id}</button>))}</div>

      {v.sample.length > 0 && (
        <>
          <div className="section">Shared commands</div>
          <div className="terminal"><div className="term-body">
            {v.sample.map((c, i) => <div key={i} className="term-line"><span className="cmd">$ {c}</span></div>)}
          </div></div>
        </>
      )}
    </Sheet>
  );
}
