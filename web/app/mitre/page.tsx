"use client";
// MITRE ATT&CK: what attackers did, as tactics in kill-chain order with the
// techniques under each. Select a technique for the sessions that used it.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useSince } from "../providers";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Fact, Loaded, Metric, PageHead, Panel, Sheet, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { num, tacticColor, tacticRank } from "@/lib/format";
import type { MitreView, Since, Technique } from "@/lib/types";

export default function MitrePage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["mitre", since], queryFn: () => api.mitre(since) });
  const overview = useQuery({ queryKey: ["overview", since], queryFn: () => api.overview(since) });
  const [tech, setTech] = useState<string | null>(null);
  const { sheet, openSession, openSource } = useDrilldown();

  return (
    <>
      <PageHead title="MITRE ATT&CK" sub="What attackers did, mapped to ATT&CK tactics and techniques"><WindowPicker /></PageHead>
      <Loaded q={q} isEmpty={(m) => !m.techniques.length} empty="No ATT&CK-mapped commands in this window.">
        {(m) => {
          const tactics = Object.entries(m.tactics).map(([label, n]) => ({ label, n, color: tacticColor(label) }))
            .sort((a, b) => tacticRank(a.label) - tacticRank(b.label));
          const topTech = [...m.techniques].sort((a, b) => (b.command_count ?? 0) - (a.command_count ?? 0))
            .map((t) => ({ label: `${t.technique_id} ${t.name}`, n: t.command_count ?? 0, key: t.technique_id, color: tacticColor(t.tactic ?? "") }));
          const sources = (overview.data?.source_ips ?? []).filter((s) => s.tactics.length)
            .map((s) => ({ label: s.src_ip, n: s.commands, key: s.src_ip }));
          return (
            <>
              <div className="metrics">
                <Metric label="Mapped commands" value={num(m.coverage.tagged)} sub={`${Math.round((m.coverage.tagged / Math.max(1, m.coverage.total)) * 100)}% of ${num(m.coverage.total)}`} />
                <Metric label="Techniques" value={num(m.techniques.length)} />
                <Metric label="Tactics" value={num(tactics.length)} sub="of 16 in ATT&CK" />
                <Metric label="Attacker sources" value={num(sources.length)} />
              </div>
              <Panel title="ATT&CK matrix" note="kill-chain order · darker = more events · select a technique">
                <Matrix view={m} onPick={setTech} />
              </Panel>
              <div className="grid-3" style={{ marginTop: 16 }}>
                <Panel title="Activity by tactic" note={`${tactics.length} observed`}><Bars rows={tactics} /></Panel>
                <Panel title="Top techniques" note="by commands"><Bars rows={topTech} limit={6} onPick={setTech} /></Panel>
                <Panel title="Top attacker sources" note="by commands"><Bars rows={sources} limit={6} onPick={openSource} /></Panel>
              </div>
            </>
          );
        }}
      </Loaded>
      {tech && <TechniqueSheet id={tech} since={since} onClose={() => setTech(null)} onSession={openSession} />}
      {sheet}
    </>
  );
}

function Matrix({ view, onPick }: { view: MitreView; onPick: (id: string) => void }) {
  const byTactic = new Map<string, Technique[]>();
  for (const t of view.techniques) {
    const k = t.tactic ?? "Other";
    byTactic.set(k, [...(byTactic.get(k) ?? []), t]);
  }
  const columns = [...byTactic.entries()].sort((a, b) => tacticRank(a[0]) - tacticRank(b[0]));
  const max = Math.max(1, ...view.techniques.map((t) => t.command_count ?? 0));
  if (!columns.length) return <Empty>No data yet.</Empty>;
  return (
    <div style={{ display: "flex", gap: 12, overflowX: "auto", paddingBottom: 8 }}>
      {columns.map(([tactic, techs], i) => (
        <div key={tactic} style={{ flex: "0 0 210px", border: "2px solid var(--ink)", borderRadius: 14, background: "var(--card)", boxShadow: "3px 3px 0 var(--ink)", overflow: "hidden" }}>
          <div style={{ padding: "9px 11px", background: "var(--paper)", borderBottom: `4px solid ${tacticColor(tactic)}` }}>
            <div className="mono muted" style={{ fontSize: "0.68rem", fontWeight: 700 }}>
              {String(i + 1).padStart(2, "0")} · {num(view.tactics[tactic] ?? techs.reduce((a, t) => a + (t.command_count ?? 0), 0))}
            </div>
            <div style={{ fontWeight: 700, fontSize: "0.84rem", marginTop: 3 }}>{tactic}</div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 7, padding: 9 }}>
            {techs.sort((a, b) => (b.command_count ?? 0) - (a.command_count ?? 0)).map((t) => {
              const heat = (t.command_count ?? 0) / max;
              return (
                <button key={t.technique_id} onClick={() => onPick(t.technique_id)} title={t.name}
                  style={{ textAlign: "left", font: "inherit", cursor: "pointer", borderRadius: 9, padding: "8px 9px",
                    border: "1.5px solid var(--line-strong)", borderLeft: `5px solid ${tacticColor(tactic)}`,
                    background: `color-mix(in srgb, var(--y-300) ${Math.round(heat * 70)}%, var(--paper))` }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <span className="mono" style={{ fontWeight: 700, fontSize: "0.74rem" }}>{t.technique_id}</span>
                    <span className="mono" style={{ fontSize: "0.68rem" }}>{num(t.command_count)}</span>
                  </div>
                  <div style={{ fontSize: "0.74rem", color: "var(--ink-2)", marginTop: 3, lineHeight: 1.35 }}>{t.name}</div>
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}

function TechniqueSheet({ id, since, onClose, onSession }: { id: string; since: Since; onClose: () => void; onSession: (id: string) => void }) {
  const q = useQuery({ queryKey: ["mitre", "technique", id, since], queryFn: () => api.technique(id, since) });
  return (
    <Sheet onClose={onClose} label={`Technique ${id}`}>
      <div className="mono muted" style={{ fontSize: "0.72rem" }}>TECHNIQUE</div>
      <Loaded q={q}>
        {(t) => (
          <>
            <h2 style={{ fontSize: "1.25rem", marginRight: 48 }}><span className="mono">{t.technique_id}</span> {t.name}</h2>
            <div className="facts">
              <Fact label="Tactic">{t.tactic ?? "—"}</Fact>
              <Fact label="Commands">{num(t.command_count)}</Fact>
              <Fact label="Sessions">{num(t.session_count)}</Fact>
              {t.url && <Fact label="Reference"><a href={t.url} target="_blank" rel="noreferrer">attack.mitre.org</a></Fact>}
            </div>
            <div className="section">Sessions</div>
            {t.sessions.length ? (
              <div className="chips">{t.sessions.map((s) => <button key={s} className="chip" onClick={() => onSession(s)}>{s}</button>)}</div>
            ) : <Empty>No events for this technique in the current window.</Empty>}
          </>
        )}
      </Loaded>
    </Sheet>
  );
}
