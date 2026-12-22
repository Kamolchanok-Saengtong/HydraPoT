"use client";
// Dashboard access: who can sign in, who is on now, and invite links. Admins
// invite, rename, revoke and remove; everyone else can only look. The server
// enforces all of that (api/v1/accounts.py); hiding buttons is a courtesy.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Empty, Loaded } from "./ui";
import { api } from "@/lib/api";

function span(s: number) {
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86400) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} days`;
}

export function AccountsPanel() {
  const q = useQuery({ queryKey: ["accounts"], queryFn: api.accounts, refetchInterval: 60_000 });
  const qc = useQueryClient();
  const done = () => qc.invalidateQueries({ queryKey: ["accounts"] });
  const [name, setName] = useState("");
  const [open, setOpen] = useState(false);
  const [made, setMade] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const invite = useMutation({ mutationFn: () => api.invite(open ? null : name.trim() || null, open ? 10 : 1),
    onSuccess: (r) => { setMade(r.link); setName(""); done(); } });
  const revoke = useMutation({ mutationFn: api.revokeInvite, onSuccess: done });
  const label = useMutation({ mutationFn: ({ id, l }: { id: number; l: string }) => api.labelInvite(id, l), onSuccess: done });
  const remove = useMutation({ mutationFn: api.deleteAccount, onSuccess: done });
  const err = [invite, revoke, label, remove].find((m) => m.isError)?.error;
  const copy = async (k: string, text: string) => { try { await navigator.clipboard.writeText(text); setCopied(k); setTimeout(() => setCopied(null), 1400); } catch { /* blocked */ } };

  return (
    <Loaded q={q} h={260}>
      {(a) => (
        <div className="stack">
          <div className="stats stats-quiet">
            <div className="stat"><span className="stat-l">Accounts</span><span className="stat-v">{a.users.length}</span></div>
            <div className="stat"><span className="stat-l">Active now</span><span className={`stat-v${a.users.some((u) => u.online) ? " good" : ""}`}>{a.users.filter((u) => u.online).length}</span><span className="stat-s">seen in the last 15 min</span></div>
            <div className="stat"><span className="stat-l">Open invites</span><span className="stat-v">{a.invites.length}</span></div>
          </div>

          {a.admin && (
            <section className="panel panel-strong">
              <div className="panel-head"><h2>Invite an operator</h2><span className="aside">the link is the credential: send it privately</span></div>
              <form className="row" onSubmit={(e) => { e.preventDefault(); invite.mutate(); }}>
                <input className="input" style={{ width: 240 }} placeholder={open ? "anyone with the link picks a name" : "their username, e.g. night-shift"}
                  value={name} onChange={(e) => setName(e.target.value)} disabled={open} aria-label="Username for the invite" />
                <label className="row small" style={{ gap: 6, fontWeight: 600 }}>
                  <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} /> Open link (up to 10 people, 24 h)
                </label>
                <button className="btn" type="submit" disabled={invite.isPending || (!open && !name.trim())} style={{ marginLeft: "auto" }}>Create invite</button>
              </form>
              {made && (
                <div className="note row" style={{ marginTop: 12, justifyContent: "space-between" }}>
                  <span className="mono small wrap-any">{made}</span>
                  <button className="btn btn-quiet btn-sm" onClick={() => copy("made", made)}>{copied === "made" ? "Copied ✓" : "Copy link"}</button>
                </div>
              )}
            </section>
          )}
          {err && <div className="error-box">{err.message}</div>}

          <section className="panel" style={{ padding: 0, overflow: "hidden" }}>
            <div className="panel-head" style={{ padding: "16px 20px 0" }}><h2>Who can sign in</h2></div>
            <div className="table-wrap" style={{ margin: 0 }}>
              <table className="t">
                <thead><tr><th>Operator</th><th>Role</th><th>Status</th><th>Joined</th><th><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {a.users.map((u) => (
                    <tr key={u.username}>
                      <td><b>{u.username}</b>{u.you && <span className="state-tag" style={{ marginLeft: 8 }}>you</span>}</td>
                      <td><span className={`state-tag${u.role === "admin" ? " acknowledged" : ""}`}>{u.role}</span></td>
                      <td className="nowrap">{u.online ? <span className="agent" style={{ "--c": "var(--success)" } as React.CSSProperties}>Active now</span>
                        : u.last_seen ? <span className="muted">Seen {span(a.now - u.last_seen)} ago</span> : <span className="muted">Never signed in</span>}</td>
                      <td className="nowrap muted">{new Date(u.created * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}</td>
                      <td className="r">
                        {a.admin && !u.you && (
                          <button className="btn btn-quiet btn-sm" disabled={remove.isPending}
                            onClick={() => { if (window.confirm(`Delete ${u.username}? They are signed out and cannot sign in again.`)) remove.mutate(u.username); }}>
                            Delete
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-head"><h2>Open invite links</h2>{!a.admin && <span className="aside">only an admin can see the links</span>}</div>
            {a.invites.length === 0 ? <Empty>No open invites.</Empty> : (
              <div className="stack" style={{ gap: 8 }}>
                {a.invites.map((i) => (
                  <div key={i.id} className="row" style={{ justifyContent: "space-between", padding: "10px 12px", border: "1px solid var(--line-strong)", borderRadius: 9 }}>
                    <span>
                      <b>{i.label || (i.for ? `For ${i.for}` : "Open link")}</b>
                      <span className="muted small" style={{ display: "block" }}>{i.uses_left} use{i.uses_left === 1 ? "" : "s"} left · expires in {span(i.expires - a.now)}</span>
                    </span>
                    {a.admin && (
                      <span className="row">
                        {i.link ? <button className="btn btn-quiet btn-sm" onClick={() => copy(String(i.id), i.link!)}>{copied === String(i.id) ? "Copied ✓" : "Copy link"}</button>
                          : <span className="muted small">link not stored: revoke and make a new one</span>}
                        <button className="btn btn-quiet btn-sm" onClick={() => { const l = window.prompt("Label for this invite", i.label ?? ""); if (l !== null) label.mutate({ id: i.id, l }); }}>Rename</button>
                        <button className="btn btn-quiet btn-sm" disabled={revoke.isPending} onClick={() => revoke.mutate(i.id)}>Revoke</button>
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </Loaded>
  );
}
