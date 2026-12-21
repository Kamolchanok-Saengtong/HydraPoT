"use client";
// Database: the schema, and a read-only SQL console. The backend accepts one
// SELECT only, opens the file mode=ro and masks secret columns of the login DB.
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Empty, Loaded, PageHead, Panel } from "@/components/ui";
import { api } from "@/lib/api";

export default function DatabasePage() {
  const schema = useQuery({ queryKey: ["schema"], queryFn: api.schema, staleTime: 5 * 60_000 });
  const [db, setDb] = useState("capture");
  const [sql, setSql] = useState("SELECT timestamp, src_ip, cmd, agent, fi_score\nFROM sessions\nORDER BY id DESC\nLIMIT 50");
  const run = useMutation({ mutationFn: () => api.query(sql, db) });

  const pickTable = (database: string, table: string) => {
    setDb(database);
    setSql(`SELECT *\nFROM ${table}\nLIMIT 50`);
  };

  return (
    <>
      <PageHead title="Database" sub="Browse the tables and run read-only SQL" />
      <div className="grid-main" style={{ gridTemplateColumns: "minmax(0, 1fr) 300px" }}>
        <Panel title="Query" note="one SELECT · read-only">
          <form onSubmit={(e) => { e.preventDefault(); run.mutate(); }} className="stack" style={{ gap: 10 }}>
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
              <div className="seg" role="group" aria-label="Database">
                {(schema.data ?? [{ db: "capture", label: "Capture data" }]).map((d) => (
                  <button type="button" key={d.db} aria-pressed={db === d.db} onClick={() => setDb(d.db)}>{d.label}</button>
                ))}
              </div>
              <button className="btn" type="submit" disabled={run.isPending}>{run.isPending ? "Running…" : "Run ⌘↵"}</button>
            </div>
            <textarea className="textarea mono" rows={6} value={sql} spellCheck={false} aria-label="SQL"
              onChange={(e) => setSql(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); run.mutate(); } }} />
          </form>
          <div style={{ marginTop: 14 }}>
            {run.isError && <div className="error">{run.error.message}</div>}
            {run.data?.error && <div className="error">{run.data.error}</div>}
            {run.data && !run.data.error && (
              run.data.rows.length === 0 ? <Empty>The query returned no rows.</Empty> : (
                <>
                  <div className="muted mono" style={{ fontSize: "0.72rem", marginBottom: 6 }}>{run.data.rows.length} row(s)</div>
                  <div className="table-wrap" style={{ maxHeight: 560, overflow: "auto" }}>
                    <table className="data">
                      <thead><tr>{run.data.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                      <tbody>
                        {run.data.rows.map((r, i) => (
                          <tr key={i}>{r.map((v, j) => (
                            <td key={j} className="mono" style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                              title={v == null ? "" : String(v)}>{v == null ? <span className="muted">NULL</span> : String(v)}</td>
                          ))}</tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )
            )}
            {!run.data && !run.isError && <Empty>Pick a table on the right or write a SELECT, then run it.</Empty>}
          </div>
        </Panel>
        <Panel title="Tables">
          <Loaded q={schema}>
            {(dbs) => (
              <div className="stack" style={{ gap: 14 }}>
                {dbs.map((d) => (
                  <div key={d.db}>
                    <div className="metric-label">{d.label} <span className="mono muted">{d.file}</span></div>
                    <div className="stack" style={{ gap: 4, marginTop: 6 }}>
                      {d.tables.map((t) => (
                        <details key={t.table}>
                          <summary style={{ cursor: "pointer", fontSize: "0.85rem", fontWeight: 600 }}>
                            <button className="chip" style={{ marginLeft: 4 }} onClick={(e) => { e.preventDefault(); pickTable(d.db, t.table); }}>
                              {t.table}
                            </button>
                          </summary>
                          <div className="mono muted" style={{ fontSize: "0.72rem", padding: "4px 0 6px 18px", lineHeight: 1.6 }}>
                            {t.columns.join(", ")}
                          </div>
                        </details>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Loaded>
          <p className="muted" style={{ fontSize: "0.76rem", marginTop: 14 }}>
            Operator accounts are managed in the <a href="/">classic dashboard</a> for now.
          </p>
        </Panel>
      </div>
    </>
  );
}
