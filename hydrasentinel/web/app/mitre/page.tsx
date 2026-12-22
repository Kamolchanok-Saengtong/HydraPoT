"use client";
// MITRE ATT&CK: observed tactics in kill-chain order, techniques under each,
// shaded by how often they were seen. Picking a technique opens its evidence
// beside the matrix; ?t=<id> picks one on arrival (links from other pages).
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { useSince } from "../providers";
import { useAnalyst } from "@/components/AiWidget";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Fact, Fresh, Loaded, PageHead, Panel, Skeleton, Stat, WindowPicker, textOn } from "@/components/ui";
import { api } from "@/lib/api";
import { num, TACTIC_ORDER, tacticColor, tacticRank } from "@/lib/format";
import type { MitreView, Since, Technique } from "@/lib/types";

export default function MitrePage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["mitre", since], queryFn: () => api.mitre(since) });
  const overview = useQuery({ queryKey: ["overview", since], queryFn: () => api.overview(since) });
  const [tech, setTech] = useState<string | null>(null);
  const drill = useDrilldown();

  useEffect(() => { const t = new URLSearchParams(window.location.search).get("t"); if (t) setTech(t); }, []);
  const pick = useCallback((id: string | null) => {
    setTech(id);
    const u = new URL(window.location.href);
    if (id) u.searchParams.set("t", id); else u.searchParams.delete("t");
    window.history.replaceState(null, "", u);
    if (id) requestAnimationFrame(() => document.getElementById("technique")?.scrollIntoView({ behavior: "smooth", block: "nearest" }));
  }, []);

  return (
    <>
      <PageHead title="MITRE ATT&CK" sub="What attackers did, mapped to ATT&CK. Pick a technique for the sessions behind it.">
        <Fresh at={q.dataUpdatedAt || undefined} />
        <WindowPicker />
      </PageHead>
      <Loaded q={q} h={360} isEmpty={(m) => !m.techniques.length}
        empty={<Empty title="No ATT&CK-mapped commands in this window">Commands are mapped as they are typed; widen the window to see earlier ones.</Empty>}>
        {(m) => {
          const pct = Math.round((m.coverage.tagged / Math.max(1, m.coverage.total)) * 100);
          const sources = (overview.data?.source_ips ?? []).filter((s) => s.tactics.length)
            .sort((a, b) => b.tactics.length - a.tactics.length || b.commands - a.commands);
          return (
            <>
              <div className="stats" style={{ marginBottom: 16 }}>
                <Stat label="Commands mapped" value={num(m.coverage.tagged)} sub={`${pct}% of ${num(m.coverage.total)} commands`} />
                <Stat label="Techniques" value={num(m.techniques.length)} />
                <Stat label="Tactics" value={num(Object.keys(m.tactics).length)} sub={`of ${TACTIC_ORDER.length} in ATT&CK`} />
                <Stat label="Furthest stage" value={furthest(m) ?? "—"} sub="latest tactic in the kill chain" />
              </div>

              <Panel title="Matrix" aside="kill-chain order · darker = seen more often">
                <Matrix view={m} sel={tech} onPick={(id) => pick(tech === id ? null : id)} />
              </Panel>

              {tech && <TechniqueDetail id={tech} since={since} onClose={() => pick(null)} onSession={drill.openSession} />}

              <div className="grid g-2" style={{ marginTop: 16 }}>
                <Panel title="Commands by tactic">
                  <Bars rows={Object.entries(m.tactics).sort((a, b) => tacticRank(a[0]) - tacticRank(b[0]))
                    .map(([label, n]) => ({ label, n, color: tacticColor(label) }))} limit={16} />
                </Panel>
                <Panel title="Sources by breadth" aside="most tactics first · click to open">
                  {sources.length === 0 ? <Empty>No source with mapped commands.</Empty> : (
                    <div className="table-wrap inset">
                      <table className="t">
                        <thead><tr><th>Source</th><th className="r">Tactics</th><th className="r">Commands</th></tr></thead>
                        <tbody>
                          {sources.slice(0, 8).map((s) => (
                            <tr key={s.src_ip} className="click" tabIndex={0} onClick={() => drill.openSource(s.src_ip)} onKeyDown={(e) => e.key === "Enter" && drill.openSource(s.src_ip)}>
                              <td className="ip">{s.src_ip}</td><td className="r num">{s.tactics.length}</td><td className="r num">{s.commands}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Panel>
              </div>
            </>
          );
        }}
      </Loaded>
      {drill.sheet}
    </>
  );
}

function furthest(m: MitreView): string | null {
  const t = Object.keys(m.tactics).sort((a, b) => tacticRank(b) - tacticRank(a));
  return t[0] ?? null;
}

function Matrix({ view, sel, onPick }: { view: MitreView; sel: string | null; onPick: (id: string) => void }) {
  const byTactic = new Map<string, Technique[]>();
  for (const t of view.techniques) byTactic.set(t.tactic ?? "Other", [...(byTactic.get(t.tactic ?? "Other") ?? []), t]);
  const columns = [...byTactic.entries()].sort((a, b) => tacticRank(a[0]) - tacticRank(b[0]));
  const unseen = TACTIC_ORDER.filter((t) => ![...byTactic.keys()].some((k) => k.toLowerCase() === t.toLowerCase()));
  const max = Math.max(1, ...view.techniques.map((t) => t.command_count ?? 0));
  return (
    <>
      <div className="matrix">
        {columns.map(([tactic, techs]) => {
          const bg = tacticColor(tactic);
          return (
            <div key={tactic} className="mx-col">
              <div className="mx-h" style={{ background: bg, color: textOn(bg) }}>
                <span>{tactic}</span><small>{num(view.tactics[tactic] ?? 0)}</small>
              </div>
              {techs.sort((a, b) => (b.command_count ?? 0) - (a.command_count ?? 0)).map((t) => {
                const heat = 1 + Math.round(((t.command_count ?? 0) / max) * 4);
                return (
                  <button key={t.technique_id} className={`mx-t heat-${heat}`} aria-pressed={sel === t.technique_id}
                    onClick={() => onPick(t.technique_id)} title={`${t.name}: ${t.command_count} commands`}>
                    <span className="id">{t.technique_id}</span>
                    <span className="n">{t.command_count}</span>
                    <span className="nm">{t.name}</span>
                  </button>
                );
              })}
            </div>
          );
        })}
      </div>
      {unseen.length > 0 && (
        <p className="muted small" style={{ margin: "14px 0 0" }}>
          <b style={{ color: "var(--ink-2)" }}>Not observed:</b> {unseen.join(" · ")}
        </p>
      )}
    </>
  );
}

function TechniqueDetail({ id, since, onClose, onSession }: { id: string; since: Since; onClose: () => void; onSession: (id: string) => void }) {
  const q = useQuery({ queryKey: ["mitre", "technique", id, since], queryFn: () => api.technique(id, since) });
  const { ask } = useAnalyst();
  return (
    <section id="technique" className="panel panel-strong" style={{ marginTop: 16, boxShadow: "var(--lift)" }} aria-label={`Technique ${id}`}>
      {q.isPending ? <Skeleton h={140} /> : q.isError ? <div className="error-box">Could not load {id}: {q.error.message}</div> : (
        <>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div>
              <div className="sheet-kicker">{q.data.tactic ?? "Technique"}</div>
              <h2 style={{ fontSize: "1.2rem", marginTop: 2 }}><span className="mono">{q.data.technique_id}</span> {q.data.name}</h2>
            </div>
            <div className="row">
              <button className="btn btn-quiet btn-sm" onClick={() => ask(`How did attackers use ${q.data.technique_id} (${q.data.name}) here, and what would it have done to a real server?`)}>Ask the analyst</button>
              {q.data.url && <a className="btn btn-quiet btn-sm" href={q.data.url} target="_blank" rel="noreferrer">attack.mitre.org ↗</a>}
              <button className="btn btn-quiet btn-sm" onClick={onClose} aria-label="Close technique">✕</button>
            </div>
          </div>
          <div className="facts">
            <Fact label="Commands">{num(q.data.command_count)}</Fact>
            <Fact label="Sessions">{num(q.data.session_count)}</Fact>
          </div>
          <h3 style={{ fontSize: "var(--t-md)", marginBottom: 8 }}>Sessions that used it <span className="muted small" style={{ fontWeight: 500 }}>click for the transcript</span></h3>
          {q.data.sessions.length
            ? <div className="chips">{q.data.sessions.map((s) => <button key={s} className="chip mono" onClick={() => onSession(s)}>{s}</button>)}</div>
            : <Empty>No session used it in this window.</Empty>}
        </>
      )}
    </section>
  );
}
