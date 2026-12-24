"use client";
// Investigation: the triage inbox. Alerts (the lifecycle the analyst drives) and
// detections (what the engine surfaced in this window) in one list, worst first,
// with the selected case open beside it. ?alert=<key> selects one on arrival.
// One source's alerts under one rule are one row (a group), expanded beside it.
// Keys: j / k move, a acknowledges, c closes, o reopens.
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSince } from "../providers";
import { useAnalyst } from "@/components/AiWidget";
import { useDrilldown } from "@/components/SessionSheet";
import { Empty, Fact, Fresh, PageHead, Severity, Skeleton, StateTag, Tactic, WindowPicker } from "@/components/ui";
import { api } from "@/lib/api";
import { ago, num, tacticRank } from "@/lib/format";
import type { Alert, AlertGroup, InvestigationItem } from "@/lib/types";

type Tab = "open" | "acknowledged" | "closed" | "all";
type State = "new" | "acknowledged" | "closed";
interface Case {
  key: string; title: string; severity: string | null; state: string | null;
  alert: Alert | null; item: InvestigationItem | null; last_seen: string | null; sessions: number; sources: number;
  group: AlertGroup | null;
}
const groupKey = (rule: string | null, src: string | null) => `group:${rule ?? ""}|${src ?? ""}`;
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const sevRank = (s: string | null) => SEV_RANK[(s ?? "").toLowerCase()] ?? 5;

export default function InvestigatePage() {
  const { since } = useSince();
  const inv = useQuery({ queryKey: ["investigation", since], queryFn: () => api.investigation(since) });
  const alerts = useQuery({ queryKey: ["alerts", "all"], queryFn: () => api.alerts() });
  const groups = useQuery({ queryKey: ["alerts", "groups"], queryFn: () => api.alertGroups() });
  const [tab, setTab] = useState<Tab>("open");
  // A member alert opened from a group: not in the list itself, so held here.
  const [member, setMember] = useState<Case | null>(null);
  const [text, setText] = useState("");
  const [sel, setSel] = useState<string | null>(null);
  const drill = useDrilldown();

  // Arrive on a case from a link elsewhere (?alert=key).
  useEffect(() => {
    const k = new URLSearchParams(window.location.search).get("alert");
    if (k) { setSel(k); setTab("all"); }
  }, []);
  const select = useCallback((k: string | null) => {
    setSel(k);
    const u = new URL(window.location.href);
    if (k) u.searchParams.set("alert", k); else u.searchParams.delete("alert");
    window.history.replaceState(null, "", u);
  }, []);

  // Detections by key, so a member opened from a group still gets its evidence.
  const items = useMemo(() => new Map((inv.data?.queue ?? []).map((it) => [it.key, it])), [inv.data]);

  const cases = useMemo<Case[]>(() => {
    const byKey = new Map<string, Case>();
    // Groups of more than one alert replace their members in the list.
    const grouped = new Set<string>();
    for (const g of groups.data?.items ?? []) {
      if (g.alert_count < 2 || !g.src_ip) continue;
      const k = groupKey(g.alert_rule, g.src_ip);
      grouped.add(k);
      byKey.set(k, { key: k, title: g.title ?? g.alert_rule ?? "Alerts", severity: g.severity, state: g.state, alert: null,
        item: null, last_seen: g.last_seen, sessions: g.sessions, sources: 1, group: g });
    }
    const inGroup = (a: Alert | null | undefined) => !!a?.src_ip && grouped.has(groupKey(a.alert_rule, a.src_ip));
    for (const a of alerts.data?.items ?? []) {
      if (inGroup(a)) continue;
      byKey.set(a.alert_key, { key: a.alert_key, title: a.title ?? a.alert_rule ?? a.alert_key, severity: a.severity, state: a.state,
        alert: a, item: null, last_seen: a.last_seen, sessions: a.member_count ?? 0, sources: a.distinct_sources ?? 0, group: null });
    }
    for (const it of inv.data?.queue ?? []) {
      if (inGroup(it.alert)) continue;
      const prev = byKey.get(it.key);
      byKey.set(it.key, { key: it.key, title: it.title, severity: it.severity, state: it.alert?.state ?? prev?.state ?? null,
        alert: it.alert ?? prev?.alert ?? null, item: it, last_seen: it.last_seen, sessions: it.member_count, sources: it.distinct_sources, group: null });
    }
    return [...byKey.values()].sort((a, b) =>
      Number(a.state === "closed") - Number(b.state === "closed") || sevRank(a.severity) - sevRank(b.severity) ||
      (b.last_seen ?? "").localeCompare(a.last_seen ?? ""));
  }, [alerts.data, groups.data, inv.data]);

  const inTab = (c: Case) => tab === "all" || (tab === "open" ? c.state === "new" : c.state === tab);
  const needle = text.trim().toLowerCase();
  const shown = cases.filter((c) => inTab(c) && (!needle || `${c.title} ${c.item?.statement ?? ""} ${c.item?.src_ips.join(" ") ?? c.alert?.link_value ?? ""} ${c.item?.technique_ids.join(" ") ?? ""}`.toLowerCase().includes(needle)));
  const count = (t: Tab) => cases.filter((c) => t === "all" || (t === "open" ? c.state === "new" : c.state === t)).length;
  const current = (member && member.key === sel ? member : null) ?? cases.find((c) => c.key === sel) ?? null;
  const parent = member && member.key === sel && member.alert
    ? cases.find((c) => c.key === groupKey(member.alert!.alert_rule, member.alert!.src_ip ?? null)) ?? null : null;
  const openMember = useCallback((a: Alert) => {
    const it = items.get(a.alert_key) ?? null;
    setMember({ key: a.alert_key, title: a.title ?? a.alert_rule ?? a.alert_key, severity: a.severity, state: a.state, alert: a,
      item: it, last_seen: a.last_seen, sessions: a.member_count ?? 0, sources: a.distinct_sources ?? 0, group: null });
    select(a.alert_key);
  }, [items, select]);

  // Keep a selection while there is something to select.
  useEffect(() => {
    if (!sel && shown.length && window.matchMedia("(min-width: 1181px)").matches) setSel(shown[0].key);
  }, [sel, shown]);

  const qc = useQueryClient();
  const change = useMutation({
    mutationFn: ({ c, state }: { c: Case; state: State }): Promise<unknown> => c.group
      ? api.setGroupState(c.group.alert_rule ?? "", c.group.src_ip ?? "", state, c.group.scope)
      : api.setAlertState(c.key, state, c.alert?.instance ?? "default"),
    onSuccess: (_r, { c, state }) => {
      if (member && c.key === member.key) setMember({ ...member, state, alert: member.alert && { ...member.alert, state } });
      return qc.invalidateQueries();
    },
  });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (t.closest("input, textarea, select, [contenteditable]") || e.metaKey || e.ctrlKey || e.altKey || document.querySelector(".sheet, .ai")) return;
      const i = shown.findIndex((c) => c.key === sel);
      if (e.key === "j" || e.key === "ArrowDown") { e.preventDefault(); const n = shown[Math.min(shown.length - 1, i + 1)]; if (n) select(n.key); }
      if (e.key === "k" || e.key === "ArrowUp") { e.preventDefault(); const n = shown[Math.max(0, i - 1)]; if (n) select(n.key); }
      if (e.key === "Escape" && parent) { e.preventDefault(); select(parent.key); return; }
      const g = current?.group;
      if ((current?.alert || g) && !change.isPending) {
        const has = (s: State) => (g ? g.states[s] > 0 : current!.state === s);
        if (e.key === "a" && has("new")) change.mutate({ c: current!, state: "acknowledged" });
        if (e.key === "c" && (g ? g.states.new + g.states.acknowledged > 0 : current!.state !== "closed")) change.mutate({ c: current!, state: "closed" });
        if (e.key === "o" && (g ? g.states.acknowledged + g.states.closed > 0 : current!.state !== "new")) change.mutate({ c: current!, state: "new" });
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [shown, sel, current, parent, change, select]);

  const s = (inv.data?.summary ?? {}) as Record<string, number>;
  return (
    <>
      <PageHead title="Investigation" sub="Alerts and detections, worst first. j / k to move, a to acknowledge, c to close.">
        <Fresh at={Math.max(inv.dataUpdatedAt, alerts.dataUpdatedAt, groups.dataUpdatedAt) || undefined} />
        <WindowPicker />
      </PageHead>

      {inv.data && (
        <div className="stats stats-quiet" style={{ marginBottom: 16 }}>
          <div className="stat"><span className="stat-l">Open alerts</span><span className={`stat-v${count("open") ? " alarm" : ""}`}>{count("open")}</span></div>
          <div className="stat"><span className="stat-l">Detections in window</span><span className="stat-v">{num(s.detections)}</span><span className="stat-s">{num(s.suppressed)} suppressed as noise</span></div>
          <div className="stat"><span className="stat-l">Sessions involved</span><span className="stat-v">{num(s.sessions)}</span><span className="stat-s">of {num(s.window_sessions)} in window</span></div>
          <div className="stat"><span className="stat-l">Techniques</span><span className="stat-v">{num(s.techniques)}</span><span className="stat-s">{num(s.tactics)} tactics</span></div>
        </div>
      )}

      <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1.35fr)", alignItems: "start" }} data-split>
        <section className="panel" style={{ padding: 0, overflow: "hidden" }} aria-label="Cases">
          <div className="tabs" role="tablist" style={{ padding: "0 12px", marginBottom: 0 }}>
            {(["open", "acknowledged", "closed", "all"] as Tab[]).map((t) => (
              <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>
                {t === "all" ? "All" : t[0].toUpperCase() + t.slice(1)} <span className="muted num">{count(t)}</span>
              </button>
            ))}
          </div>
          <div style={{ padding: 12, borderBottom: "1px solid var(--line)" }}>
            <input className="input" style={{ width: "100%" }} placeholder="Search title, address, technique" value={text}
              onChange={(e) => setText(e.target.value)} aria-label="Search cases" />
          </div>
          {(inv.isPending || alerts.isPending || groups.isPending) && <div style={{ padding: 12 }}><Skeleton h={160} /></div>}
          {!inv.isPending && !alerts.isPending && !groups.isPending && shown.length === 0 && (
            <div style={{ padding: 16 }}>
              <Empty title={tab === "open" && !needle ? "Inbox zero" : "Nothing here"}>
                {needle ? "No case matches this search." : tab === "open"
                  ? "No open alerts. Detections that meet a rule in alert_rules.yml land here."
                  : "No cases in this tab for the chosen window."}
              </Empty>
            </div>
          )}
          <div style={{ maxHeight: "calc(100vh - 300px)", overflowY: "auto" }}>
            {shown.map((c) => {
              const on = c.key === sel || c.key === parent?.key;
              return (
                <button key={c.key} className={`alert-item${c.state === "acknowledged" ? " acked" : ""}${c.group ? " grouped" : ""}`}
                  aria-current={on ? "true" : undefined}
                  style={on ? { background: "var(--y-100)" } : undefined} onClick={() => select(c.key)}>
                  <Severity value={c.severity} />
                  <span className="t">{c.title}</span>
                  <span className="when">{ago(c.last_seen)}</span>
                  <span className="f">
                    {c.state ? <StateTag state={c.state} /> : <span className="state-tag">detection</span>}
                    {c.group ? (
                      <>{"  "}<span className="stack-count" title={`${num(c.group.alert_count)} alerts from one source under one rule`}>
                        ×{num(c.group.alert_count)}</span>{"  "}<span className="mono">{c.group.src_ip}</span> · {num(c.sessions)} session{c.sessions === 1 ? "" : "s"}</>
                    ) : <>{"  "}{c.sources} source{c.sources === 1 ? "" : "s"} · {c.sessions} session{c.sessions === 1 ? "" : "s"}</>}
                  </span>
                </button>
              );
            })}
          </div>
        </section>

        <div style={{ position: "sticky", top: 20 }}>
          {current?.group ? <GroupDetail c={current} g={current.group} change={change} onOpen={openMember} onSource={drill.openSource} />
            : current ? <CaseDetail c={current} change={change} onSession={drill.openSession} onSource={drill.openSource}
              back={parent ? () => select(parent.key) : undefined} />
            : <section className="panel"><Empty title="Pick a case">Its evidence, sessions and lifecycle open here.</Empty></section>}
        </div>
      </div>
      {drill.sheet}
    </>
  );
}

type Change = ReturnType<typeof useMutation<unknown, Error, { c: Case; state: State }>>;

function GroupDetail({ c, g, change, onOpen, onSource }: { c: Case; g: AlertGroup; change: Change; onOpen: (a: Alert) => void; onSource: (ip: string) => void }) {
  const { ask } = useAnalyst();
  const rule = g.alert_rule ?? "", src = g.src_ip ?? "";
  const members = useInfiniteQuery({
    queryKey: ["alerts", "group", rule, src],
    queryFn: ({ pageParam }) => api.groupAlerts(rule, src, pageParam),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.has_more ? last.offset + last.limit : undefined),
  });
  const rows = members.data?.pages.flatMap((p) => p.items) ?? [];
  const total = members.data?.pages[0]?.total ?? g.alert_count;
  const { new: open, acknowledged: acked, closed } = g.states;
  return (
    <section className="panel panel-strong" aria-label={c.title} style={{ maxHeight: "calc(100vh - 40px)", overflowY: "auto" }}>
      <div className="row" style={{ gap: 8 }}>
        <Severity value={g.severity} />
        <StateTag state={g.state} />
        <span className="stack-count">×{num(g.alert_count)}</span>
        <span className="muted mono small" style={{ marginLeft: "auto" }}>{rule}</span>
      </div>
      <h2 style={{ fontSize: "1.2rem", margin: "10px 0 6px" }}>{c.title}</h2>
      <p style={{ margin: "0 0 6px" }}>
        One source, <span className="mono">{src}</span>, raised {num(g.alert_count)} alerts under this rule
        {g.first_seen && g.last_seen ? <> between {g.first_seen.slice(5, 16)} and {g.last_seen.slice(5, 16)}</> : null}.
      </p>
      <p className="muted small" style={{ margin: 0 }}>Each alert is a different command sequence from the same address, so they are shown as one incident.</p>

      <div className="row" style={{ margin: "16px 0 4px" }}>
        {open > 0 && <button className="btn" disabled={change.isPending} onClick={() => change.mutate({ c, state: "acknowledged" })}>
          Acknowledge {open === g.alert_count ? "all" : num(open)} <kbd className="muted small">a</kbd></button>}
        {open + acked > 0 && <button className="btn btn-quiet" disabled={change.isPending} onClick={() => change.mutate({ c, state: "closed" })}>
          Close all <kbd className="muted small">c</kbd></button>}
        {acked + closed > 0 && <button className="btn btn-quiet" disabled={change.isPending} onClick={() => change.mutate({ c, state: "new" })}>
          Reopen all <kbd className="muted small">o</kbd></button>}
        <button className="btn btn-quiet" style={{ marginLeft: "auto" }}
          onClick={() => ask(`${src} raised ${g.alert_count} "${c.title}" alerts between ${g.first_seen ?? "?"} and ${g.last_seen ?? "?"}. What is this source doing, how severe is it, and what should I do next?`)}>
          Ask the analyst
        </button>
      </div>
      {change.isError && <div className="error-box" style={{ marginTop: 8 }}>{change.error.message}</div>}

      <div className="facts">
        <Fact label="Alerts">{num(g.alert_count)}</Fact>
        <Fact label="Open">{num(open)}</Fact>
        <Fact label="Acknowledged">{num(acked)}</Fact>
        <Fact label="Closed">{num(closed)}</Fact>
        <Fact label="Sessions">{num(g.sessions)}</Fact>
        <Fact label="Last seen">{g.last_seen?.slice(5, 16) ?? "—"}</Fact>
      </div>

      <div className="sheet-section">
        <h3>Source <small>click for the profile</small></h3>
        <div className="chips"><button className="chip mono" onClick={() => onSource(src)}>{src}</button></div>
      </div>

      <div className="sheet-section">
        <h3>Alerts in this group <small>newest first · click one for its evidence</small></h3>
        {members.isPending && <Skeleton h={120} />}
        {members.isError && <div className="error-box">{members.error.message}</div>}
        <div className="member-list">
          {rows.map((a) => (
            <button key={a.alert_key} className={`alert-item${a.state === "acknowledged" ? " acked" : ""}`} onClick={() => onOpen(a)}>
              <Severity value={a.severity} />
              <span className="t mono small">{a.link_type === "same_sequence" ? `sequence ${(a.link_value ?? "").slice(0, 12)}` : (a.link_value ?? a.alert_key)}</span>
              <span className="when">{ago(a.last_seen)}</span>
              <span className="f"><StateTag state={a.state} />{"  "}{a.member_count ?? 0} session{a.member_count === 1 ? "" : "s"}</span>
            </button>
          ))}
        </div>
        {members.hasNextPage && (
          <button className="btn btn-quiet" style={{ marginTop: 8 }} disabled={members.isFetchingNextPage} onClick={() => members.fetchNextPage()}>
            {members.isFetchingNextPage ? "Loading…" : `Show more (${num(total - rows.length)} left)`}
          </button>
        )}
      </div>
    </section>
  );
}

function CaseDetail({ c, change, onSession, onSource, back }: { c: Case; change: Change; onSession: (id: string) => void; onSource: (ip: string) => void; back?: () => void }) {
  const { ask } = useAnalyst();
  const v = c.item, a = c.alert;
  const ips = v?.src_ips ?? (a?.src_ip ? [a.src_ip] : a?.link_type === "src_ip" && a.link_value ? [a.link_value] : []);
  return (
    <section className="panel panel-strong" aria-label={c.title} style={{ maxHeight: "calc(100vh - 40px)", overflowY: "auto" }}>
      {back && <button className="btn btn-quiet small" style={{ marginBottom: 10 }} onClick={back}>← Back to the group <kbd className="muted small">esc</kbd></button>}
      <div className="row" style={{ gap: 8 }}>
        <Severity value={c.severity} />
        {c.state ? <StateTag state={c.state} /> : <span className="state-tag">detection only</span>}
        <span className="muted mono small" style={{ marginLeft: "auto" }}>{v?.rule_id ?? a?.detection_rule ?? ""}</span>
      </div>
      <h2 style={{ fontSize: "1.2rem", margin: "10px 0 6px" }}>{c.title}</h2>
      {v?.statement && <p style={{ margin: "0 0 6px" }}>{v.statement}</p>}
      {(v?.why || v?.rule_reason) && <p className="muted small" style={{ margin: 0 }}>{v.why || v.rule_reason}</p>}

      <div className="row" style={{ margin: "16px 0 4px" }}>
        {a ? (
          <>
            {c.state === "new" && <button className="btn" disabled={change.isPending} onClick={() => change.mutate({ c, state: "acknowledged" })}>Acknowledge <kbd className="muted small">a</kbd></button>}
            {c.state !== "closed" && <button className="btn btn-quiet" disabled={change.isPending} onClick={() => change.mutate({ c, state: "closed" })}>Close <kbd className="muted small">c</kbd></button>}
            {c.state !== "new" && <button className="btn btn-quiet" disabled={change.isPending} onClick={() => change.mutate({ c, state: "new" })}>Reopen <kbd className="muted small">o</kbd></button>}
          </>
        ) : <span className="muted small">No alert was raised: this detection met no rule in alert_rules.yml.</span>}
        <button className="btn btn-quiet" style={{ marginLeft: "auto" }}
          onClick={() => ask(`Explain the finding "${c.title}"${ips.length ? ` involving ${ips.join(", ")}` : ""}: what happened, how severe is it, and what should I do next?`)}>
          Ask the analyst
        </button>
      </div>
      {change.isError && <div className="error-box" style={{ marginTop: 8 }}>{change.error.message}</div>}
      {a?.acknowledged_by && <p className="muted small" style={{ margin: "6px 0 0" }}>Last changed by {a.acknowledged_by}.</p>}

      <div className="facts">
        <Fact label="Sessions">{c.sessions}</Fact>
        <Fact label="Sources">{c.sources}</Fact>
        <Fact label="Commands">{v?.command_count ?? "—"}</Fact>
        <Fact label="First seen">{(v?.first_seen ?? a?.first_seen)?.slice(5, 16) ?? "—"}</Fact>
        <Fact label="Last seen">{(v?.last_seen ?? a?.last_seen)?.slice(5, 16) ?? "—"}</Fact>
        <Fact label="Linked by">{(v?.link_type ?? a?.link_type ?? "—").replace(/_/g, " ")}</Fact>
      </div>

      {ips.length > 0 && (
        <div className="sheet-section">
          <h3>Sources <small>click for the profile</small></h3>
          <div className="chips">{ips.map((ip) => <button key={ip} className="chip mono" onClick={() => onSource(ip)}>{ip}</button>)}</div>
        </div>
      )}

      {v && v.techniques.length > 0 && (
        <div className="sheet-section">
          <h3>ATT&CK story</h3>
          <div className="chips" style={{ marginBottom: 8 }}>{v.tactics.slice().sort((x, y) => tacticRank(x) - tacticRank(y)).map((t) => <Tactic key={t} name={t} />)}</div>
          <div className="chips">{v.techniques.map((t) => (
            <Link key={t.id} className="chip" href={`/mitre/?t=${encodeURIComponent(t.id)}`}><span className="tech">{t.id}</span> {t.name}</Link>))}</div>
        </div>
      )}

      {v && v.member_ids.length > 0 && (
        <div className="sheet-section">
          <h3>Sessions <small>click for the transcript</small></h3>
          <div className="chips">{v.member_ids.map((id) => <button key={id} className="chip mono" onClick={() => onSession(id)}>{id}</button>)}</div>
        </div>
      )}

      {v && v.sample.length > 0 && (
        <div className="sheet-section">
          <h3>Commands they share</h3>
          <div className="term"><div className="term-body" style={{ maxHeight: 240 }}>
            {v.sample.map((cmd, i) => <div key={i} className="term-line" style={{ gridTemplateColumns: "1fr" }}><span className="cmd"><span className="term-prompt">$ </span>{cmd}</span></div>)}
          </div></div>
        </div>
      )}

      {!v && (
        <p className="muted small" style={{ marginTop: 16 }}>
          This alert&apos;s detection is outside the chosen window. Widen the window to see its full evidence.
        </p>
      )}
    </section>
  );
}
