// Every request the dashboard makes. Same origin as the backend (FastAPI serves
// /app), so the operator's session cookie rides along; the API key never reaches
// the browser. A 401 means the session ended: go back to the login page.
import type {
  Accounts, AssistantInfo, SoarStatus, SummaryView,
  Alert, AlertGroup, AssistantReply, Detection, FeedRow, Health, Investigation, Ioc, MitreTechniqueDetail,
  MitreView, OperatorSession, Overview, Page, QueryItem, QueryResult, SchemaDb, SessionDetail,
  Since, SourceDetail,
} from "./types";

/** /alerts names its fields for the public API (alert_id, scope, correlation);
 *  the rest of the dashboard uses the storage shape. One place maps them. */
type RawAlert = Partial<Alert> & { alert_id?: string; scope?: string; delivered_at?: string | null;
  correlation?: { link_type?: string; correlation_id?: string } };
function toAlert(a: RawAlert): Alert {
  const cid = a.correlation?.correlation_id ?? "";
  return {
    ...(a as Alert),
    alert_key: a.alert_key ?? a.alert_id ?? "",
    instance: a.instance ?? a.scope ?? "default",
    link_type: a.link_type ?? a.correlation?.link_type ?? null,
    link_value: a.link_value ?? (cid.includes(":") ? cid.slice(cid.indexOf(":") + 1) : null),
    routed_at: a.routed_at ?? a.delivered_at ?? null,
  };
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function toLogin(): never {
  const here = window.location.pathname + window.location.search;
  window.location.assign(`/_hp/login?next=${encodeURIComponent(here)}`);
  throw new ApiError(401, "signed out");
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { credentials: "same-origin", ...init });
  if (res.status === 401) toLogin();
  if (!res.ok) {
    let detail = res.statusText;
    try {
      detail = (await res.json()).detail ?? detail;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return res.json() as Promise<T>;
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}

const v1 = (path: string, params: Record<string, string | number | undefined | null> = {}) =>
  request<unknown>(`/api/v1${path}${qs(params)}`);

// The CSRF token pairs with the session cookie; fetched once, cached.
let csrf: Promise<string> | null = null;
export function session(): Promise<OperatorSession> {
  return request<OperatorSession>("/_hp/session");
}
async function csrfToken(): Promise<string> {
  csrf ??= session().then((s) => s.csrf);
  return csrf;
}
async function post<T>(path: string, body: unknown): Promise<T> {
  return request<T>(`/api/v1${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-HP-CSRF": await csrfToken() },
    body: JSON.stringify(body),
  });
}

export const api = {
  health: () => v1("/health") as Promise<Health>,
  overview: (since: Since) => v1("/overview", { since }) as Promise<Overview>,
  series: (since: Since) => v1("/overview/series", { since }) as Promise<{ t: string; attacks: number }[]>,
  geo: (since: Since) =>
    v1("/overview/geo", { since }) as Promise<{ ip: string; country?: string; lat?: number; lon?: number; count?: number }[]>,
  queue: (since: Since) =>
    v1("/overview/queue", { since }) as Promise<{ session_id: string; ip: string; score: number; chain: string[]; techniques: string[] }[]>,
  feed: (since: Since, limit = 100) => v1("/feed", { since, limit }) as Promise<FeedRow[]>,
  authTop: (limit = 8) => v1("/auth/top", { limit }) as Promise<{ usernames: QueryItem[]; passwords: QueryItem[] }>,
  sessions: (since: Since, limit = 100, offset = 0) =>
    v1("/sessions", { since, limit, offset }) as Promise<Page<{ session_id: string; src_ip: string; commands: number; first_seen: string; last_seen: string }>>,
  session: (id: string) => v1(`/sessions/${encodeURIComponent(id)}`) as Promise<SessionDetail>,
  source: (ip: string) => v1(`/sources/${encodeURIComponent(ip)}`) as Promise<SourceDetail>,
  alerts: async (state?: string) => {
    const r = (await v1("/alerts", { state, limit: 200 })) as Page<RawAlert> & { counts: Record<string, number> };
    return { ...r, items: r.items.map(toAlert) };
  },
  alertGroups: (state?: string) =>
    v1("/alerts/groups", { state, limit: 500 }) as Promise<Page<AlertGroup> & { counts: Record<string, number> }>,
  /** One group's alerts, newest first. */
  groupAlerts: async (alert_rule: string, src_ip: string, offset = 0) => {
    const r = (await v1("/alerts", { alert_rule, src_ip, limit: 100, offset })) as Page<RawAlert>;
    return { ...r, items: r.items.map(toAlert) };
  },
  setGroupState: (alert_rule: string, src_ip: string, state: "new" | "acknowledged" | "closed", instance = "default") =>
    post<{ changed: number; state: string; by: string }>("/alerts/groups/state", { alert_rule, src_ip, state, instance }),
  detections: (since: Since) => v1("/detections", { since, limit: 200 }) as Promise<Page<Detection>>,
  investigation: (since: Since) => v1("/investigation", { since }) as Promise<Investigation>,
  mitre: (since: Since) => v1("/threats/mitre", { since }) as Promise<MitreView>,
  technique: (id: string, since: Since) =>
    v1(`/threats/mitre/${encodeURIComponent(id)}`, { since }) as Promise<MitreTechniqueDetail>,
  iocs: (since: Since, type?: string) => v1("/threats/iocs", { since, type, limit: 500 }) as Promise<Page<Ioc>>,
  components: () => v1("/agents/health") as Promise<{ name: string; ok: boolean | null; detail: string }[]>,
  schema: () => v1("/schema") as Promise<SchemaDb[]>,
  query: (sql: string, db = "capture") => v1("/query", { sql, db }) as Promise<QueryResult>,
  ask: (question: string, history: { role: string; content: string }[]) =>
    post<AssistantReply>("/assistant", { question, history }),
  setAlertState: (alert_key: string, state: "new" | "acknowledged" | "closed", instance = "default") =>
    post<{ alert_key: string; state: string; by: string }>("/alerts/state", { alert_key, state, instance }),
  soar: () => v1("/soar/status") as Promise<SoarStatus>,
  stixUrl: "/api/v1/threats/stix",
  accounts: () => v1("/accounts") as Promise<Accounts>,
  invite: (username: string | null, uses = 1) => post<{ link: string; for: string | null }>("/accounts/invite", { username, uses }),
  revokeInvite: (id: number) => post<{ ok: boolean }>("/accounts/invite/revoke", { id }),
  labelInvite: (id: number, label: string) => post<{ ok: boolean }>("/accounts/invite/label", { id, label }),
  deleteAccount: (username: string) => post<{ ok: boolean }>("/accounts/delete", { username }),
  summaryView: (since: Since) => v1("/views/summary", { since }) as Promise<SummaryView>,
  assistantInfo: () => v1("/views/assistant") as Promise<AssistantInfo>,
};
