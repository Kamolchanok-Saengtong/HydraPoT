"use client";
// Threat Intel: indicators pulled from what attackers typed (threat_intel/
// ioc_extractor.py), grouped as the Dash page groups them. Benign observables
// (a package mirror, a public resolver) are not indicators and never appear.
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useSince } from "../providers";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Loaded, Metric, PageHead, Panel, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { COLORS, num } from "@/lib/format";

const HASH = new Set(["md5", "sha1", "sha256", "hash"]);
const WALLET = new Set(["wallet_btc", "wallet_eth", "wallet_xmr"]);
const IP = new Set(["ipv4", "ipv6", "ip"]);

export default function IntelPage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["iocs", since], queryFn: () => api.iocs(since) });
  // Credentials are counted, never listed: /threats/iocs leaves attacker-typed
  // passwords out on purpose (api/services/common.py iocs), /overview counts them.
  const overview = useQuery({ queryKey: ["overview", since], queryFn: () => api.overview(since) });
  const credentials = overview.data?.iocs?.by_type?.credential ?? 0;
  const [type, setType] = useState("all");
  const [text, setText] = useState("");
  const { sheet, openSession } = useDrilldown();

  const byType = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of q.data?.items ?? []) m.set(i.type, (m.get(i.type) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [q.data]);

  return (
    <>
      <PageHead title="Threat Intel" sub="Indicators extracted from attacker commands">
        <WindowPicker />
        <a className="btn btn-ghost" href={api.stixUrl} download="hydrapot-iocs.stix.json">Export STIX</a>
      </PageHead>
      <Loaded q={q}>
        {(p) => {
          const count = (pred: (t: string) => boolean) => p.items.filter((i) => pred(i.type)).length;
          const rows = p.items.filter((i) => (type === "all" || i.type === type) &&
            (!text || i.value.toLowerCase().includes(text.toLowerCase())));
          return (
            <>
              <div className="metrics">
                <Metric label="Total indicators" value={num(p.total)} />
                <Metric label="IP addresses" value={num(count((t) => IP.has(t)))} />
                <Metric label="Domains / URLs" value={num(count((t) => t === "domain" || t === "url"))} />
                <Metric label="File hashes" value={num(count((t) => HASH.has(t)))} />
                <Metric label="Wallet addresses" value={num(count((t) => WALLET.has(t)))} />
                <Metric label="Credentials tried" value={num(credentials)} sub="counted, not listed" />
              </div>
              {p.items.length === 0 ? (
                <Empty>No indicators in this window{credentials ? ` apart from ${credentials} credential pair(s), which are counted but never listed` : ""}.</Empty>
              ) : (
                <div className="grid-main">
                  <Panel title="Top indicators" note="by how often they were seen">
                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 12 }}>
                      <div className="seg" role="group" aria-label="Indicator type">
                        <button aria-pressed={type === "all"} onClick={() => setType("all")}>all</button>
                        {byType.map(([t]) => <button key={t} aria-pressed={type === t} onClick={() => setType(t)}>{t}</button>)}
                      </div>
                      <input className="input" style={{ maxWidth: 240 }} placeholder="Search values" value={text}
                        onChange={(e) => setText(e.target.value)} aria-label="Search indicators" />
                    </div>
                    <div className="table-wrap" style={{ maxHeight: 560, overflowY: "auto" }}>
                      <table className="data">
                        <thead><tr><th>Type</th><th>Value</th><th>Seen</th><th>Sessions</th><th>Last seen</th></tr></thead>
                        <tbody>
                          {rows.map((i) => (
                            <tr key={i.type + i.value}>
                              <td><span className="chip">{i.type}</span></td>
                              <td className="cmd">{i.value}</td>
                              <td className="num">{num(i.occurrences)}</td>
                              <td>
                                <div className="chips">
                                  {(i.sessions ?? []).slice(0, 3).map((s) => (
                                    <button key={s} className="chip" onClick={() => openSession(s)}>{s.slice(-6)}</button>
                                  ))}
                                  {(i.sessions?.length ?? 0) > 3 && <span className="muted mono">+{i.sessions!.length - 3}</span>}
                                </div>
                              </td>
                              <td className="mono">{i.last_seen ?? "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </Panel>
                  <Panel title="Indicators by type">
                    <Bars rows={byType.map(([label, n]) => ({ label, n }))} color={COLORS.orange} limit={12} onPick={setType} />
                  </Panel>
                </div>
              )}
            </>
          );
        }}
      </Loaded>
      {sheet}
    </>
  );
}
