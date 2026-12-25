// Shapes returned by /api/v1 (see api/v1/ and api/services/). Only the fields the
// dashboard reads are declared; the API may return more.

export type Since = "15m" | "1h" | "24h" | "7d" | "all";

export interface Health {
  status: "ok" | "degraded" | string;
  database: string;
  events: number;
  sessions: number;
  latest_event: string | null;
  seconds_since_last_event: number | null;
  collecting: boolean;
  degraded_components: string[];
  dependencies: Record<string, { ok: boolean | null; off?: boolean; checks: string; detail: string }>;
  disk: { percent_used: number; free_gb: number; warn: boolean };
  resources: { cpu_percent: number; memory_percent: number; load1_percent: number; warn: boolean };
  recent: { cowrie_fallbacks_1h: number; cowrie_fallbacks_24h: number };
}

export interface Component { name: string; ok: boolean | null; detail: string }

export interface Window { start: string; end: string; reference: string; preset: string; bucket_seconds: number }

export interface Technique {
  technique_id: string;
  name: string;
  tactic?: string;
  url?: string;
  command_count?: number;
}

export interface OverviewSession {
  session_id: string;
  src_ip: string;
  commands: number;
  technique_count: number;
  tactic_count: number;
  tactics: string[];
  technique_ids: string[];
  first_seen: string;
  last_seen: string;
}

export interface SourceIp {
  src_ip: string;
  commands: number;
  sessions: number;
  login_attempts: number;
  first_seen: string;
  last_seen: string;
  tactics: string[];
}

export interface Overview {
  window: Window;
  funnel: {
    connections: number;
    login_attempts: number;
    login_success: number;
    login_failed: number;
    refused_capacity: number;
    refused_per_source?: number;
    distinct_auth_ips: number;
  };
  activity: { command_count: number; session_count: number; active_sessions: number; distinct_src_ips: number };
  timeline: { bucket_start: string; commands: number; logins: number; sessions: number }[];
  /** Set by /views/summary, which sends only the top rows of sessions and source_ips. */
  sessions_total?: number;
  source_ips_total?: number;
  source_ips: SourceIp[];
  sessions: OverviewSession[];
  mitre: {
    tactics: Record<string, number>;
    techniques: { technique_id: string; name: string; count: number }[];
    coverage: { tagged: number; untagged: number; total: number };
  };
  iocs: { by_type: Record<string, number>; distinct_total: number; new_vs_prev: number; recurring: number; compared: boolean };
  categories: Record<string, number>;
  session_stats: {
    duration_p50_s: number; duration_p90_s: number; commands_p50: number; commands_p90: number;
    duration_bands: Record<string, number>;
  };
  operational: {
    agents_used: Record<string, number>;
    avg_latency_ms: number;
    fi_distribution: Record<string, number>;
    electricity_cost_thb: number;
    cloud_cost_usd: number;
  };
  detections: Record<string, number>;
  alerts: Record<string, number>;
}

export interface FeedRow { ts: string; at?: string; ip: string; cmd: string; fi: number; agent: string; kind: string }

/** A command as /ws/events pushes it: one row of the capture DB's sessions table. */
export interface LiveCommand {
  id: number;
  timestamp?: string;
  session_id?: string;
  src_ip?: string;
  cmd?: string;
  response?: string;
  agent?: string;
  fi_score?: number;
  latency_ms?: number;
  instance?: string;
  [key: string]: unknown;
}

export interface Alert {
  id: number;
  instance: string;
  alert_key: string;
  alert_rule: string | null;
  detection_rule: string | null;
  link_type: string | null;
  link_value: string | null;
  title: string | null;
  severity: string | null;
  member_count: number | null;
  distinct_sources: number | null;
  first_seen: string | null;
  last_seen: string | null;
  created_at: string | null;
  updated_at: string | null;
  state: "new" | "acknowledged" | "closed" | string;
  acknowledged_by: string | null;
  routed_at: string | null;
  src_ip?: string | null;
}

/** One source's alerts under one rule (/alerts/groups). A bot that varies its
 *  commands raises an alert per session; this is how they stay one row. */
export interface AlertGroup {
  alert_rule: string | null;
  src_ip: string | null;
  title: string | null;
  severity: string | null;
  state: "new" | "acknowledged" | "closed" | string;
  states: { new: number; acknowledged: number; closed: number };
  alert_count: number;
  sessions: number;
  first_seen: string | null;
  last_seen: string | null;
  /** Set when the group is a single alert: open it as that alert. */
  alert_id: string | null;
  scope: string;
}

export interface Page<T> { items: T[]; total: number; limit: number; offset: number; has_more: boolean }

export interface SessionCommand {
  sequence: number;
  timestamp: string;
  command: string;
  technique_id: string | null;
  technique: string | null;
  operational: { fi_score: number; agent: string; latency_ms: number };
}

export interface Detection {
  detection_id: string;
  bucket: string;
  title: string;
  detection_rule: string;
  reason: string;
  severity: string | null;
}

export interface Correlation {
  correlation_id: string;
  link_type: string;
  statement: string;
  related_sessions: string[];
  member_count: number;
  distinct_sources: number;
  surfaced: boolean;
  severity: string | null;
}

export interface Ioc {
  type: string;
  value: string;
  occurrences: number;
  sessions: string[] | null;
  first_seen: string | null;
  last_seen: string | null;
  techniques: string[] | null;
}

export interface SessionDetail {
  session_id: string;
  src_ip: string;
  first_seen: string;
  last_seen: string;
  duration_s: number;
  command_count: number;
  commands_per_minute: number;
  summary: Record<string, number | string>;
  mitre: { tactics: string[]; techniques: Technique[] };
  commands: SessionCommand[];
  operational: {
    agents_used: Record<string, number>;
    avg_fi_score: number;
    max_fi_score: number;
    avg_latency_ms: number;
    electricity_cost_thb: number;
    cloud_cost_usd: number;
  };
  iocs: Ioc[];
  correlations: Correlation[];
  detections: Detection[];
  alerts: Alert[];
}

export interface SourceDetail {
  src_ip: string;
  summary: Record<string, number | string>;
  note: string;
  sessions: { session_id: string; commands: number; first_seen: string; last_seen: string }[];
  tactics: string[];
  iocs: Ioc[];
  detections: Detection[];
}

export interface QueueItem { session_id: string; ip: string; score: number; chain: string[]; techniques: string[] }

export interface MitreView {
  tactics: Record<string, number>;
  techniques: Technique[];
  coverage: { tagged: number; untagged: number; total: number };
  window: Window;
}

export interface MitreTechniqueDetail extends Technique {
  sessions: string[];
  session_count: number;
  [key: string]: unknown;
}

export interface InvestigationItem {
  key: string;
  alert: Alert | null;
  severity: string | null;
  severity_rules: { id?: string; reason?: string; level?: string }[] | string[];
  title: string;
  link_type: string;
  statement: string;
  rule_id: string | null;
  rule_reason: string;
  member_ids: string[];
  member_count: number;
  distinct_sources: number;
  src_ips: string[];
  command_count: number | null;
  distinct_commands: number | null;
  tactics: string[];
  technique_ids: string[];
  techniques: { id: string; name: string; url: string; tactic: string }[];
  sample: string[];
  first_seen: string | null;
  last_seen: string | null;
  why: string | null;
}

export interface Investigation {
  summary: Record<string, number | Record<string, number>>;
  queue: InvestigationItem[];
}

export interface SchemaDb { db: string; file: string; label: string; tables: { table: string; columns: string[] }[] }

export interface QueryItem { label: string; n: number }

export interface QueryResult { columns: string[]; rows: unknown[][]; error?: string }

export interface AssistantReply { answer: string; tools: unknown[]; error?: string; unavailable?: boolean }

export interface OperatorSession { username: string; role: string; csrf: string }

export interface SoarStatus {
  alerts_raised: boolean;
  hook_on: boolean; hook_rules: string[]; hook_sent: number; last: string | null;
  playbook_on: boolean; soc_on: boolean; soc_sent: number;
  teams_cfg: boolean; teams_on: boolean; teams_own: number; teams_soar: number; teams_sent: number;
  fw_on: boolean; firewall_rules: number; firewall_last: string;
  feed_on: boolean; feed_total: number;
  canary_on: boolean; canary_port: number; canary_trips: number;
  n_active: number;
}

/** /views/assistant: whether the AI analyst is configured, and what to suggest. */
export interface AssistantInfo { available: boolean; greeting: string | null; unavailable: string | null; suggestions: string[] }

/** /views/summary: everything the Overview page shows, computed like the Dash Summary. */
export interface SummaryView {
  window: string;
  sensors: number;
  any_data: boolean;
  empty_window?: boolean;
  range_note: string | null;
  overview: Overview;
  no_data?: { total: number; hidden: number; hidden_from: string[]; port: number | null };
  map: { countries: { country: string; commands: number; sources: number }[]; geolocated: number; message: string | null };
  alerts: { counts: Record<string, number>; open: Alert[]; more: number; by_severity?: Record<string, number> };
  high_impact: number;
  commands: number;
  savings: {
    cloud_saved_usd: number; cloud_avoided_pct: number; energy_saved_thb: number; energy_avoided_pct: number;
    n_total: number; n_cloud: number; n_switches: number;
  };
  intel: { band: string; agent: string; commands: number; pct: number; agent_label: string; color: string }[];
  agents: { legend: { label: string; color: string; pct: number }[]; sessions: number };
  auth: { users: [string, number][]; passwords: [string, number][]; unique: number; probes: number; attempts: number; src_ips: number } | null;
}

/** /accounts: who can sign in, and open invites (links only for admins). */
export interface Accounts {
  me: string; admin: boolean; now: number;
  users: { username: string; role: string; created: number; you: boolean; last_seen: number | null; online: boolean }[];
  invites: { id: number; for: string | null; label: string | null; uses_left: number; expires: number; link: string | null }[];
}
