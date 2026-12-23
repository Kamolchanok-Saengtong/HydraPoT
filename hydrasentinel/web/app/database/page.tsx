"use client";
// Database: the schema, starter queries and a read-only SQL console. The
// backend accepts one SELECT only, opens the file mode=ro and masks secret
// columns of the login DB, so nothing typed here can change data.
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AccountsPanel } from "@/components/Accounts";
import { Empty, Loaded, PageHead, Panel } from "@/components/ui";
import { api } from "@/lib/api";
import type { QueryResult } from "@/lib/types";

const STARTERS: [string, string][] = [
  ["Latest commands", "SELECT timestamp, src_ip, cmd, agent, fi_score\nFROM sessions\nORDER BY id DESC\nLIMIT 50"],
  ["High-impact commands", "SELECT timestamp, src_ip, session_id, cmd, fi_score\nFROM sessions\nWHERE fi_score >= 3\nORDER BY id DESC\nLIMIT 100"],
  ["Busiest sources", "SELECT src_ip, COUNT(*) AS commands, COUNT(DISTINCT session_id) AS sessions\nFROM sessions\nGROUP BY src_ip\nORDER BY commands DESC\nLIMIT 25"],
  ["Who answered", "SELECT agent, COUNT(*) AS commands, ROUND(AVG(latency_ms)) AS avg_ms\nFROM sessions\nGROUP BY agent\nORDER BY commands DESC"],
  ["Open alerts", "SELECT severity, title, member_count, distinct_sources, last_seen\nFROM alerts\nWHERE state = 'new'\nORDER BY last_seen DESC"],
];

function toCsv(r: QueryResult): string {
  const cell = (v: unknown) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  return [r.columns.map(cell).join(","), ...r.rows.map((row) => row.map(cell).join(","))].join("\n");
}

export default function DatabasePage() {
  const schema = useQuery({ queryKey: ["schema"], queryFn: api.schema, staleTime: 5 * 60_000 });
  const [db, setDb] = useState("capture");
  const [sql, setSql] = useState(STARTERS[0][1]);
  const run = useMutation({ mutationFn: (v: { sql: string; db: string }) => api.query(v.sql, v.db) });
  const go = (s = sql, d = db) => { setSql(s); setDb(d); run.mutate({ sql: s, db: d }); };
  const res = run.data && !run.data.error ? run.data : null;
  const [tab, setTab] = useState<"sql" | "access">("sql");

  const download = () => {
    if (!res) return;
    const url = URL.createObjectURL(new Blob([toCsv(res)], { type: "text/csv" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "hydrapot-query.csv" });
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <PageHead title="Database" sub="The capture data, read-only, and who can sign in to this dashboard." />
      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === "sql"} onClick={() => setTab("sql")}>SQL console</button>
        <button role="tab" aria-selected={tab === "access"} onClick={() => setTab("access")}>Dashboard access</button>
      </div>
      {tab === "access" ? <AccountsPanel /> : <div className="grid g-main" style={{ gridTemplateColumns: "minmax(0, 1fr) 300px", alignItems: "start" }}>
        <div className="stack">
          <Panel title="Query" aside="⌘/Ctrl + Enter to run">
            <div className="row" style={{ marginBottom: 10 }}>
              {STARTERS.map(([label, q]) => <button key={label} className="chip" onClick={() => go(q, "capture")}>{label}</button>)}
            </div>
            <form onSubmit={(e) => { e.preventDefault(); go(); }} className="stack" style={{ gap: 10 }}>
              <textarea className="textarea" rows={7} value={sql} spellCheck={false} aria-label="SQL"
                onChange={(e) => setSql(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); go(); } }} />
              <div className="row">
                <div className="seg seg-sm" role="group" aria-label="Database">
                  {(schema.data ?? [{ db: "capture", label: "Capture data" }]).map((d) => (
                    <button type="button" key={d.db} aria-pressed={db === d.db} onClick={() => setDb(d.db)}>{d.label}</button>
                  ))}
                </div>
                <button className="btn" type="submit" disabled={run.isPending} style={{ marginLeft: "auto" }}>{run.isPending ? "Running…" : "Run query"}</button>
              </div>
            </form>
          </Panel>

          <Panel title="Result" aside={res ? `${res.rows.length} row${res.rows.length === 1 ? "" : "s"}` : undefined}>
            {run.isError && <div className="error-box">{run.error.message}</div>}
            {run.data?.error && <div className="error-box">{run.data.error}</div>}
            {res && (res.rows.length === 0 ? <Empty>The query returned no rows.</Empty> : (
              <>
                <div className="row" style={{ marginBottom: 10 }}><button className="btn btn-quiet btn-sm" onClick={download}>Download CSV</button></div>
                <div className="table-wrap inset scroll">
                  <table className="t">
                    <thead><tr>{res.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                    <tbody>
                      {res.rows.map((r, i) => (
                        <tr key={i}>{r.map((v, j) => (
                          <td key={j} className="mono" style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: "0.78rem" }}
                            title={v == null ? "" : String(v)}>{v == null ? <span className="muted">NULL</span> : String(v)}</td>
                        ))}</tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ))}
            {!run.data && !run.isError && <Empty>Pick a starter query or a table, or write a SELECT.</Empty>}
          </Panel>
        </div>

        <Panel title="Tables" aside="click to browse">
          <Loaded q={schema} h={240}>
            {(dbs) => (
              <div className="stack" style={{ gap: 16 }}>
                {dbs.map((d) => (
                  <div key={d.db}>
                    <div className="small" style={{ fontWeight: 700 }}>{d.label} <span className="mono muted" style={{ fontWeight: 400 }}>{d.file}</span></div>
                    <div className="stack" style={{ gap: 2, marginTop: 6 }}>
                      {d.tables.map((t) => (
                        <details key={t.table}>
                          <summary className="row" style={{ cursor: "pointer", gap: 6, flexWrap: "nowrap" }}>
                            <button className="link-btn mono small" onClick={(e) => { e.preventDefault(); go(`SELECT *\nFROM ${t.table}\nLIMIT 50`, d.db); }}>{t.table}</button>
                            <span className="muted small">{t.columns.length} columns</span>
                          </summary>
                          <div className="mono muted" style={{ fontSize: "0.72rem", padding: "4px 0 8px 14px", lineHeight: 1.7 }}>{t.columns.join(", ")}</div>
                        </details>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Loaded>
        </Panel>
      </div>}
    </>
  );
}
