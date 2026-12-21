"use client";
// SOAR: what HydraPoT is connected to, whether each connection is live, and
// exactly what information each one carries. Same data as the Dash page
// (hydrasentinel/pages/response.py soar_status).
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Loaded, Metric, PageHead } from "@/components/ui";
import { api } from "@/lib/api";

const PASTEL = { blue: "#DCEBFF", lav: "#E8E1FF", mint: "#DDF5E6", sun: "#FFF0C2", rose: "#FFE0DC" };
type Pastel = keyof typeof PASTEL;

function Status({ on }: { on: boolean }) {
  return (
    <span className="mono" style={{ fontSize: "0.72rem", fontWeight: 800, letterSpacing: "0.04em", padding: "4px 12px",
      borderRadius: 999, border: "2px solid var(--ink)", whiteSpace: "nowrap",
      background: on ? "var(--success)" : "#fff", color: on ? "#fff" : "var(--ink-3)" }}>
      {on ? "● ACTIVE" : "○ INACTIVE"}
    </span>
  );
}

function Node({ title, sub, color, on }: { title: string; sub: string; color: Pastel; on: boolean }) {
  return (
    <div style={{ background: PASTEL[color], border: "2px solid var(--ink)", borderRadius: 18, padding: "14px 18px",
      minWidth: 180, textAlign: "center", boxShadow: "3px 3px 0 var(--ink)" }}>
      <div style={{ fontWeight: 800 }}>{title}</div>
      <div style={{ fontSize: "0.78rem", color: "var(--ink-2)", margin: "2px 0 10px" }}>{sub}</div>
      <Status on={on} />
    </div>
  );
}

const Arrow = () => <div aria-hidden style={{ fontSize: "1.8rem", fontWeight: 800 }}>→</div>;

function Chips({ label, items, bg = "#fff" }: { label: string; items: string[]; bg?: string }) {
  if (!items.length) return null;
  return (
    <div style={{ marginTop: 14 }}>
      <div className="metric-label" style={{ marginBottom: 7 }}>{label}</div>
      <div className="chips">{items.map((i) => (
        <span key={i} style={{ background: bg, border: "2px solid var(--ink)", borderRadius: 999, padding: "4px 12px",
          fontSize: "0.82rem", fontWeight: 600 }}>{i}</span>))}</div>
    </div>
  );
}

function Card({ name, what, color, on, target, count, countLabel, children }: {
  name: string; what: string; color: Pastel; on: boolean; target?: string | null;
  count: number; countLabel: string; children: ReactNode;
}) {
  return (
    <div style={{ flex: "1 1 360px", minWidth: 0, border: "2px solid var(--ink)", borderRadius: 20, background: "#fff",
      overflow: "hidden", boxShadow: "4px 4px 0 var(--ink)" }}>
      <div style={{ background: PASTEL[color], padding: "16px 20px", borderBottom: "2px solid var(--ink)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ fontWeight: 800, fontSize: "1.15rem", letterSpacing: "-0.02em" }}>{name}</div>
          <Status on={on} />
        </div>
        <div style={{ color: "var(--ink-2)", fontSize: "0.88rem", marginTop: 5 }}>{what}</div>
        <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginTop: 12 }}>
          <span style={{ fontSize: "2.3rem", fontWeight: 800, letterSpacing: "-0.03em" }}>{count}</span>
          <span style={{ fontWeight: 600, fontSize: "0.88rem" }}>{countLabel}</span>
        </div>
      </div>
      <div style={{ padding: "4px 20px 20px" }}>
        {target && <div className="mono muted" style={{ fontSize: "0.76rem", marginTop: 12, overflowWrap: "anywhere" }}>{target}</div>}
        {children}
      </div>
    </div>
  );
}

export default function SoarPage() {
  const q = useQuery({ queryKey: ["soar"], queryFn: api.soar, refetchInterval: 30_000 });
  return (
    <>
      <PageHead title="SOAR" sub="Security orchestration: what HydraPoT is connected to, and what it sends there" />
      <Loaded q={q}>
        {(s) => (
          <>
            <div className="metrics">
              <Metric label="Connections active" value={`${s.n_active} / 7`} />
              <Metric label="Alerts sent to SOAR" value={s.hook_sent} />
              <Metric label="Last alert sent" value={s.last ? s.last.slice(11, 19) : "—"} />
              <Metric label="Teams cards sent" value={s.teams_sent} />
              <Metric label="Indicators shared" value={s.feed_total} />
            </div>

            <div className="section">Pipeline</div>
            <p className="muted" style={{ fontSize: "0.85rem", marginTop: -4 }}>An alert flows left to right. A green badge means that stage is live.</p>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <Node title="HydraPoT" sub="detects and raises the alert" color="sun" on={s.alerts_raised} /><Arrow />
              <Node title="Webhook" sub="pushes the alert" color="blue" on={s.hook_on} /><Arrow />
              <Node title="SOAR playbook" sub="n8n: enrich, route, respond" color="lav" on={s.playbook_on} /><Arrow />
              <div className="stack" style={{ gap: 10 }}>
                <Node title="Microsoft Teams" sub="incident card" color="mint" on={s.teams_on} />
                <Node title="Firewall" sub="DENY the attacker" color="rose" on={s.fw_on} />
                <Node title="Threat feed" sub="share the IOCs" color="lav" on={s.feed_on} />
              </div>
            </div>

            <div className="section">Connections</div>
            <p className="muted" style={{ fontSize: "0.85rem", marginTop: -4 }}>Each connection, what triggers it and exactly what information it carries.</p>
            <div style={{ display: "flex", gap: 20, flexWrap: "wrap" }}>
              <Card name="n8n SOAR playbook" what="HydraPoT's n8n channel sends each alert to the playbook webhook" color="blue"
                on={s.hook_on} target={s.last ? `last alert sent ${s.last}` : null} count={s.hook_sent} countLabel="alerts sent">
                <Chips label="RULES THAT SEND ALERTS HERE" items={s.hook_rules} bg={PASTEL.sun} />
                <Chips label="SENT IN THE ALERT" items={["alert id", "title", "severity", "alert rule applied", "sessions", "distinct sources", "last seen"]} />
                <Chips label="THE PLAYBOOK THEN PULLS FROM HYDRAPOT" items={["attacker IP", "MITRE ATT&CK techniques", "ATT&CK tactics", "extracted IOCs"]} bg={PASTEL.lav} />
              </Card>
              <Card name="SOC incident page" what="HydraPoT's soc channel opens the incident; the playbook enriches it" color="sun"
                on={s.soc_on} target={`alerts.yml channel: ${s.soc_on ? "enabled" : "off"}`} count={s.soc_sent} countLabel="incidents opened">
                <Chips label="INCIDENT SHOWS" items={["alert title", "severity", "alert rule applied", "summary"]} />
                <Chips label="ADDED BY THE PLAYBOOK" items={["attacker IP", "ATT&CK techniques", "IOCs", "threat-intel verdicts", "block decision"]} bg={PASTEL.lav} />
              </Card>
              <Card name="Microsoft Teams" what="HydraPoT's own alert card, plus the SOAR's response card" color="mint" on={s.teams_on}
                target={`alerts.yml channel: ${s.teams_cfg ? "enabled" : "off"} | HydraPoT sent ${s.teams_own} | SOAR sent ${s.teams_soar}`}
                count={s.teams_sent} countLabel="cards delivered">
                <Chips label="CARD CONTENTS" items={["attacker IP", "MITRE ATT&CK tactics", "MITRE ATT&CK techniques", "triggering IOC", "threat-intel verdicts", "active-defense result", "playbook decision"]} />
              </Card>
              <Card name="Firewall (active defense)" what="A DENY rule for the attacker address" color="rose" on={s.fw_on}
                target={s.fw_on ? s.firewall_last : "no rule issued yet"} count={s.firewall_rules} countLabel="deny rules issued">
                <Chips label="INFORMATION USED" items={["attacker IP"]} />
                <Chips label="MODE" items={["simulated: logged, not applied"]} bg={PASTEL.sun} />
              </Card>
              <Card name="Threat feed (blocklist)" what="Indicators published for other machines to pull" color="lav" on={s.feed_on}
                target={s.feed_on ? "blocklist.txt on the SOC server" : "nothing published yet"} count={s.feed_total} countLabel="indicators published">
                <Chips label="INDICATOR TYPES" items={["attacker IPs", "file hashes", "URLs", "domains"]} />
                <Chips label="USED BY" items={["firewalls", "proxies", "EDR agents on other hosts"]} bg={PASTEL.sun} />
              </Card>
              <Card name="Canary trap" what="A bait file reveals the attacker's own machine" color="rose" on={s.canary_on}
                target={s.canary_on ? `bait /home/mlops/admin_backup_notes.txt, listener :${s.canary_port}` : "off: canary.enabled in config.yaml"}
                count={s.canary_trips} countLabel="trips">
                <Chips label="CAPTURED WHEN OPENED" items={["real IP address", "proxy / VPN header", "browser User-Agent", "language", "time"]} />
                <Chips label="ALERT GOES TO" items={["every channel in alerts.yml (Teams, n8n, SOC page)"]} bg={PASTEL.sun} />
              </Card>
            </div>
          </>
        )}
      </Loaded>
    </>
  );
}
