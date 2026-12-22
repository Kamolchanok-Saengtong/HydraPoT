"use client";
// Threat Intel: indicators pulled from what attackers typed (threat_intel/
// ioc_extractor.py), with the actions an analyst takes next: copy one, copy
// the filtered list as a blocklist, export STIX. Benign observables (a package
// mirror, a public resolver) are not indicators and never appear.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useSince } from "../providers";
import { useDrilldown } from "@/components/SessionSheet";
import { Bars, Empty, Fresh, Loaded, PageHead, Panel, Stat, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { ago, num } from "@/lib/format";

const HASH = new Set(["md5", "sha1", "sha256", "hash"]);
const WALLET = new Set(["wallet_btc", "wallet_eth", "wallet_xmr"]);
const IP = new Set(["ipv4", "ipv6", "ip"]);

function useCopy() {
  const [done, setDone] = useState<string | null>(null);
  return {
    done,
    copy: async (key: string, text: string) => {
      try { await navigator.clipboard.writeText(text); setDone(key); setTimeout(() => setDone(null), 1400); } catch { /* clipboard blocked */ }
    },
  };
}

export default function IntelPage() {
  const { since } = useSince();
  const q = useQuery({ queryKey: ["iocs", since], queryFn: () => api.iocs(since) });
  // Credentials are counted, never listed: /threats/iocs leaves attacker-typed
  // passwords out on purpose (api/services/common.py iocs), /overview counts them.
  const overview = useQuery({ queryKey: ["overview", since], queryFn: () => api.overview(since) });
  const credentials = overview.data?.iocs?.by_type?.credential ?? 0;
  const [type, setType] = useState("all");
  const [text, setText] = useState("");
  const { copy, done } = useCopy();
  const { sheet, openSession } = useDrilldown();

  useEffect(() => { const t = new URLSearchParams(window.location.search).get("type"); if (t && t !== "credential") setType(t); }, []);

  const byType = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of q.data?.items ?? []) m.set(i.type, (m.get(i.type) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [q.data]);

  return (
    <>
      <PageHead title="Threat Intel" sub="Indicators extracted from attacker commands, ready to block or share.">
        <Fresh at={q.dataUpdatedAt || undefined} />
        <WindowPicker />
        <a className="btn btn-dark" href={api.stixUrl} download="hydrapot-iocs.stix.json">Export STIX 2.1</a>
      </PageHead>
      <Loaded q={q} h={320}>
        {(p) => {
          const count = (pred: (t: string) => boolean) => p.items.filter((i) => pred(i.type)).length;
          const needle = text.trim().toLowerCase();
          const rows = p.items.filter((i) => (type === "all" || i.type === type) && (!needle || i.value.toLowerCase().includes(needle)));
          return (
            <>
              <div className="stats" style={{ marginBottom: 16 }}>
                <Stat label="Indicators" value={num(p.total)} onClick={() => setType("all")} />
                <Stat label="IP addresses" value={num(count((t) => IP.has(t)))} />
                <Stat label="Domains and URLs" value={num(count((t) => t === "domain" || t === "url"))} />
                <Stat label="File hashes" value={num(count((t) => HASH.has(t)))} />
                <Stat label="Wallets" value={num(count((t) => WALLET.has(t)))} />
                <Stat label="Credentials tried" value={num(credentials)} sub="counted, never listed" />
              </div>
              {p.items.length === 0 ? (
                <Empty title="No indicators in this window">
                  {credentials ? `Only ${credentials} credential value(s), which are counted but never listed. ` : ""}
                  Addresses, URLs, hashes and wallets appear here as attackers type them.
                </Empty>
              ) : (
                <div className="grid g-main" style={{ gridTemplateColumns: "minmax(0, 2.4fr) minmax(0, 1fr)", alignItems: "start" }}>
                  <Panel title="Indicators" aside={`${rows.length} shown · most seen first`}>
                    <div className="row" style={{ marginBottom: 12 }}>
                      <input className="input" style={{ width: 240 }} placeholder="Search values" value={text}
                        onChange={(e) => setText(e.target.value)} aria-label="Search indicators" />
                      {type !== "all" && <button className="chip" aria-pressed="true" onClick={() => setType("all")}>{type} ✕</button>}
                      <button className="btn btn-quiet btn-sm" style={{ marginLeft: "auto" }} disabled={!rows.length}
                        onClick={() => copy("all", rows.map((i) => i.value).join("\n"))}>
                        {done === "all" ? "Copied ✓" : `Copy ${rows.length} as a list`}
                      </button>
                    </div>
                    <div className="table-wrap scroll">
                      <table className="t">
                        <thead><tr><th>Type</th><th>Value</th><th className="r">Seen</th><th>Sessions</th><th>Last seen</th><th><span className="sr-only">Copy</span></th></tr></thead>
                        <tbody>
                          {rows.map((i) => (
                            <tr key={i.type + i.value}>
                              <td><button className="chip" onClick={() => setType(i.type)} title="Show only this type">{i.type}</button></td>
                              <td className="cmd">{i.value}</td>
                              <td className="r num">{num(i.occurrences)}</td>
                              <td>
                                <div className="chips">
                                  {(i.sessions ?? []).slice(0, 3).map((s) => <button key={s} className="chip mono" onClick={() => openSession(s)} title={s}>{s.slice(-6)}</button>)}
                                  {(i.sessions?.length ?? 0) > 3 && <span className="muted small">+{i.sessions!.length - 3}</span>}
                                </div>
                              </td>
                              <td className="nowrap muted">{ago(i.last_seen)}</td>
                              <td className="r"><button className="btn btn-quiet btn-sm" onClick={() => copy(i.type + i.value, i.value)}>{done === i.type + i.value ? "✓" : "Copy"}</button></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </Panel>
                  <Panel title="By type" aside="click to filter">
                    <Bars rows={byType.map(([label, n]) => ({ label, n, color: "#b04f07" }))} limit={14} onPick={setType} />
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
