// Labels and colours, copied from the Dash dashboard so a value looks the same in
// both while they run side by side:
//   FI_*, AGENT_*      hydrasentinel/theme.py (FI labels from prompt/fi_manager.py)
//   TACTIC_*           hydrasentinel/pages/mitre.py MITRE_STAGES / TACTIC_ORDER

export const COLORS = {
  ink: "#171512",
  ink3: "#6F685C",
  paper: "#FFFCF2",
  y100: "#FBEFC9",
  y300: "#F6CF5C",
  y400: "#F5B21B",
  y500: "#E09B10",
  y700: "#9A6B08",
  orange: "#C45A0A",
  critical: "#D92D20",
  success: "#159447",
  line: "rgba(38, 35, 31, 0.14)",
};

export const FI_LABEL: Record<number, string> = {
  0: "Read/Display",
  1: "Create/Install",
  2: "Modify/Navigate",
  3: "Service/Download/Elevate",
  4: "Impact/Delete/Passwd",
};
export const FI_COLOR: Record<number, string> = { 0: "#9aa3ad", 1: "#6fb1ff", 2: COLORS.y300, 3: "#ff9f5a", 4: "#ff6b6b" };
export const THREAT_LEVEL: Record<number, string> = { 0: "Low", 1: "Elevated", 2: "Moderate", 3: "High", 4: "Critical" };

export const AGENT_LABEL: Record<string, string> = {
  cowrie: "Cowrie (Traditional)",
  on_device: "On-device LLM",
  cloud: "Cloud LLM",
};
export const AGENT_COLOR: Record<string, string> = { cowrie: COLORS.y300, on_device: COLORS.y400, cloud: COLORS.orange };
export const agentLabel = (a?: string | null) => (a ? AGENT_LABEL[a] ?? a : "—");
export const agentColor = (a?: string | null) => (a ? AGENT_COLOR[a] ?? COLORS.ink3 : COLORS.ink3);

export const TACTIC_ORDER = [
  "Reconnaissance", "Resource Development", "Initial Access", "Execution",
  "Persistence", "Privilege Escalation", "Defense Evasion", "Stealth",
  "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
  "Collection", "Command and Control", "Exfiltration", "Impact",
];
const STAGES: [string, string[], string][] = [
  ["COMPROMISE", ["Execution", "Persistence", "Privilege Escalation"], "#7EB3C8"],
  ["INFILTRATION", ["Discovery", "Credential Access", "Lateral Movement"], "#5B7FA6"],
  ["DATA LOSS", ["Command And Control", "Impact", "Stealth", "Defense Impairment"], "#2F4A6B"],
];
const TACTIC_COLOR: Record<string, string> = Object.fromEntries(
  STAGES.flatMap(([, tactics, color]) => tactics.map((t) => [t.toLowerCase(), color])),
);
export const tacticColor = (t: string) => TACTIC_COLOR[t.toLowerCase()] ?? COLORS.ink3;
export const tacticRank = (t: string) => {
  const i = TACTIC_ORDER.findIndex((x) => x.toLowerCase() === t.toLowerCase());
  return i === -1 ? TACTIC_ORDER.length : i;
};

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export const num = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString("en-US"));

export function pct(part: number, whole: number): string {
  if (!whole) return "0%";
  return `${Math.round((part / whole) * 100)}%`;
}

/** "2026-09-30 15:27:44" (UTC, as the DB stores it) -> Date. */
export function parseTs(ts?: string | null): Date | null {
  if (!ts) return null;
  const d = new Date(ts.includes("T") ? ts : ts.replace(" ", "T") + "Z");
  return Number.isNaN(d.getTime()) ? null : d;
}

export function ago(ts?: string | null): string {
  const d = parseTs(ts);
  if (!d) return "—";
  const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function duration(seconds?: number | null): string {
  if (seconds == null) return "—";
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

/** HH:MM from a DB timestamp, for chart axes. */
export const hhmm = (ts: string) => (ts.length >= 16 ? ts.slice(11, 16) : ts);
