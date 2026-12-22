"use client";
// Response (SOAR): what HydraPoT is connected to, whether each connection is
// live, and exactly what it carries. Same data as the Dash page
// (hydrasentinel/pages/response.py soar_status).
import { useQuery } from "@tanstack/react-query";
import { Fresh, Loaded, PageHead, Stat } from "@/components/ui";
import { api } from "@/lib/api";
import type { SoarStatus } from "@/lib/types";

function Dot({ on }: { on: boolean }) {
  return <span className={`sev ${on ? "" : "sev-none"}`} style={{ justifySelf: "start", ...(on ? { color: "var(--success)", background: "var(--success-bg)" } : {}) }}>{on ? "active" : "inactive"}</span>;
}

function Stage({ title, sub, on }: { title: string; sub: string; on: boolean }) {
  return (
    <div style={{ border: `2px solid ${on ? "var(--ink)" : "var(--line-strong)"}`, borderRadius: 12, padding: "10px 14px", background: on ? "var(--surface)" : "var(--paper)", minWidth: 150, boxShadow: on ? "var(--lift)" : "none" }}>
      <div className="row" style={{ justifyContent: "space-between", flexWrap: "nowrap", gap: 8 }}><b>{title}</b><Dot on={on} /></div>
      <div className="muted small">{sub}</div>
    </div>
  );
}
const Arrow = () => <span aria-hidden style={{ fontWeight: 800, color: "var(--ink-3)" }}>→</span>;

function Carries({ label, items }: { label: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div style={{ marginTop: 10 }}>
      <div className="muted small" style={{ fontWeight: 650, marginBottom: 5 }}>{label}</div>
      <div className="chips">{items.map((i) => <span key={i} className="chip">{i}</span>)}</div>
    </div>
  );
}

function Connection({ name, what, on, count, countLabel, target, children }: {
  name: string; what: string; on: boolean; count: number; countLabel: string; target?: string | null; children: React.ReactNode;
}) {
  return (
    <details className="fold" style={{ borderRadius: 0, border: 0, borderBottom: "1px solid var(--line)" }}>
      <summary style={{ display: "grid", gridTemplateColumns: "10px 84px minmax(0, 1.4fr) auto minmax(0, 0.9fr)", gap: 14, alignItems: "center" }}>
        <Dot on={on} />
        <span><b>{name}</b><span className="muted small" style={{ display: "block" }}>{what}</span></span>
        <span style={{ textAlign: "right" }}><b className="num" style={{ fontSize: "1.15rem" }}>{count}</b> <span className="muted small">{countLabel}</span></span>
        <span className="muted small mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={target ?? ""}>{target}</span>
      </summary>
      <div className="fold-body" style={{ paddingLeft: 140 }}>{children}</div>
    </details>
  );
}

export default function SoarPage() {
  const q = useQuery({ queryKey: ["soar"], queryFn: api.soar, refetchInterval: 30_000 });
  return (
    <>
      <PageHead title="Response" sub="Where alerts go after HydraPoT raises them, and what each connection carries.">
        <Fresh at={q.dataUpdatedAt || undefined} />
      </PageHead>
      <Loaded q={q} h={360}>{(s) => <Body s={s} />}</Loaded>
    </>
  );
}

function Body({ s }: { s: SoarStatus }) {
  return (
    <>
      <div className="stats" style={{ marginBottom: 16 }}>
        <Stat label="Connections active" value={`${s.n_active} / 7`} tone={s.n_active ? "good" : undefined} />
        <Stat label="Alerts sent to SOAR" value={s.hook_sent} sub={s.last ? `last ${s.last}` : "none yet"} />
        <Stat label="Teams cards" value={s.teams_sent} />
        <Stat label="Deny rules" value={s.firewall_rules} sub="simulated" />
        <Stat label="Indicators shared" value={s.feed_total} />
        <Stat label="Canary trips" value={s.canary_trips} tone={s.canary_trips ? "alarm" : undefined} />
      </div>

      <section className="panel">
        <div className="panel-head"><h2>Pipeline</h2><span className="aside">an alert flows left to right</span></div>
        <div className="row" style={{ gap: 12, alignItems: "center" }}>
          <Stage title="HydraPoT" sub="detects, raises the alert" on={s.alerts_raised} /><Arrow />
          <Stage title="Webhook" sub="pushes the alert" on={s.hook_on} /><Arrow />
          <Stage title="SOAR playbook" sub="n8n: enrich, route, respond" on={s.playbook_on} /><Arrow />
          <div className="stack" style={{ gap: 8 }}>
            <Stage title="Microsoft Teams" sub="incident card" on={s.teams_on} />
            <Stage title="Firewall" sub="deny the attacker" on={s.fw_on} />
            <Stage title="Threat feed" sub="share the indicators" on={s.feed_on} />
          </div>
        </div>
      </section>

      <div className="section">
        <div className="section-head"><div><h2>Connections</h2><p>Click one for what triggers it and exactly what information it carries.</p></div></div>
        <section className="panel" style={{ padding: 0, overflow: "hidden" }}>
          <Connection name="n8n SOAR playbook" what="each alert goes to the playbook webhook" on={s.hook_on} count={s.hook_sent} countLabel="alerts sent" target={s.last ? `last sent ${s.last}` : null}>
            <Carries label="Rules that send alerts here" items={s.hook_rules} />
            <Carries label="Sent in the alert" items={["alert id", "title", "severity", "alert rule", "sessions", "distinct sources", "last seen"]} />
            <Carries label="The playbook then pulls from HydraPoT" items={["attacker IP", "ATT&CK techniques", "ATT&CK tactics", "extracted indicators"]} />
          </Connection>
          <Connection name="SOC incident page" what="opens the incident; the playbook enriches it" on={s.soc_on} count={s.soc_sent} countLabel="incidents" target={`alerts.yml: ${s.soc_on ? "enabled" : "off"}`}>
            <Carries label="Incident shows" items={["alert title", "severity", "alert rule", "summary"]} />
            <Carries label="Added by the playbook" items={["attacker IP", "ATT&CK techniques", "indicators", "threat-intel verdicts", "block decision"]} />
          </Connection>
          <Connection name="Microsoft Teams" what="HydraPoT's alert card, plus the SOAR response card" on={s.teams_on} count={s.teams_sent} countLabel="cards"
            target={`HydraPoT ${s.teams_own} · SOAR ${s.teams_soar}${s.teams_cfg ? "" : " · channel off"}`}>
            <Carries label="Card contents" items={["attacker IP", "ATT&CK tactics", "ATT&CK techniques", "triggering indicator", "threat-intel verdicts", "active-defense result", "playbook decision"]} />
          </Connection>
          <Connection name="Firewall" what="a deny rule for the attacker address (simulated: logged, not applied)" on={s.fw_on} count={s.firewall_rules} countLabel="deny rules" target={s.fw_on ? s.firewall_last : "no rule issued yet"}>
            <Carries label="Information used" items={["attacker IP"]} />
          </Connection>
          <Connection name="Threat feed" what="indicators published for other machines to pull" on={s.feed_on} count={s.feed_total} countLabel="published" target={s.feed_on ? "blocklist.txt on the SOC server" : "nothing published yet"}>
            <Carries label="Indicator types" items={["attacker IPs", "file hashes", "URLs", "domains"]} />
            <Carries label="Used by" items={["firewalls", "proxies", "EDR agents on other hosts"]} />
          </Connection>
          <Connection name="Canary trap" what="a bait file that reveals the attacker's own machine" on={s.canary_on} count={s.canary_trips} countLabel="trips"
            target={s.canary_on ? `listener :${s.canary_port}` : "off: canary.enabled in config.yaml"}>
            <Carries label="Captured when opened" items={["real IP address", "proxy / VPN header", "browser User-Agent", "language", "time"]} />
            <Carries label="Alert goes to" items={["every channel in alerts.yml"]} />
          </Connection>
        </section>
      </div>
    </>
  );
}
