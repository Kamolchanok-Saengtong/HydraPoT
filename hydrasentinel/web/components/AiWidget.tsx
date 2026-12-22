"use client";
// The AI analyst (api/assistant.py), a panel that floats over every page so an
// analyst can ask about what they are looking at without leaving it. Any page
// can open it with a question through useAnalyst().ask(...).
//
// Answers are Markdown and may quote attacker input, so raw HTML is never
// rendered (react-markdown escapes it by default; do not add rehype-raw).
import { useMutation, useQuery } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import Markdown from "react-markdown";
import { api } from "@/lib/api";
import { SQUID_INK, SQUID_LIGHT } from "@/lib/squid";

interface Msg { role: "user" | "assistant"; content: string; tools?: string[]; error?: boolean }

const AnalystContext = createContext<{ ask: (q: string) => void }>({ ask: () => {} });
export const useAnalyst = () => useContext(AnalystContext);

function toolName(t: unknown): string {
  if (typeof t === "string") return t;
  if (t && typeof t === "object") {
    const o = t as Record<string, unknown>;
    return String(o.name ?? o.tool ?? "tool");
  }
  return "tool";
}

const HISTORY_KEY = "hp.analyst";

export function AnalystProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [text, setText] = useState("");
  const msgsRef = useRef<Msg[]>([]);
  msgsRef.current = msgs;
  const log = useRef<HTMLDivElement>(null);
  const field = useRef<HTMLInputElement>(null);
  const info = useQuery({ queryKey: ["assistant-info"], queryFn: api.assistantInfo, staleTime: Infinity, enabled: open });

  // The conversation survives page changes and reloads within this tab.
  useEffect(() => {
    try {
      const saved = sessionStorage.getItem(HISTORY_KEY);
      if (saved) setMsgs(JSON.parse(saved));
    } catch { /* storage blocked */ }
  }, []);
  useEffect(() => {
    try { sessionStorage.setItem(HISTORY_KEY, JSON.stringify(msgs.slice(-20))); } catch { /* ignore */ }
  }, [msgs]);

  const mutation = useMutation({
    mutationFn: ({ q, history }: { q: string; history: Msg[] }) =>
      api.ask(q, history.filter((m) => !m.error).map(({ role, content }) => ({ role, content }))),
    onSuccess: (r) => setMsgs((m) => [...m, r.error || r.unavailable
      ? { role: "assistant", content: r.error || "The analyst is not configured.", error: true }
      : { role: "assistant", content: r.answer, tools: [...new Set((r.tools ?? []).map(toolName))] }]),
    onError: (e) => setMsgs((m) => [...m, { role: "assistant", content: `Could not reach the analyst: ${e.message}`, error: true }]),
  });

  const send = useCallback((q: string) => {
    q = q.trim();
    if (!q || mutation.isPending) return;
    mutation.mutate({ q, history: msgsRef.current });
    setMsgs((m) => [...m, { role: "user", content: q }]);
    setText("");
  }, [mutation]);

  const ask = useCallback((q: string) => { setOpen(true); send(q); }, [send]);

  useEffect(() => { log.current?.scrollTo({ top: log.current.scrollHeight, behavior: "smooth" }); }, [msgs, mutation.isPending, open]);
  useEffect(() => {
    if (!open) return;
    field.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  const off = info.data && !info.data.available;
  return (
    <AnalystContext.Provider value={{ ask }}>
      {children}
      {open && (
        <section className="ai" role="dialog" aria-label="AI security analyst">
          <div className="ai-head">
            {/* eslint-disable-next-line @next/next/no-img-element -- inline data URI */}
            <img src={SQUID_LIGHT} alt="" />
            <div><b>Security analyst</b><small>Reads your capture data with read-only tools</small></div>
            {msgs.length > 0 && <button onClick={() => setMsgs([])} aria-label="Start a new conversation" title="New conversation" style={{ marginLeft: "auto" }}>↺</button>}
            <button onClick={() => setOpen(false)} aria-label="Close the analyst" style={msgs.length ? { marginLeft: 0 } : undefined}>✕</button>
          </div>
          <div className="ai-log" ref={log} aria-live="polite">
            {off ? (
              <div className="msg msg-bot msg-off"><Markdown>{info.data?.unavailable ?? "The analyst is not configured."}</Markdown></div>
            ) : msgs.length === 0 ? (
              <>
                <div className="msg msg-bot">
                  {info.data?.greeting ? <Markdown>{info.data.greeting}</Markdown> : "Ask me about sessions, sources, alerts or techniques. I answer from your data and say which tables I read."}
                </div>
                <div className="ai-sugg">
                  {(info.data?.suggestions ?? []).map((s) => <button key={s} onClick={() => send(s)}>{s}</button>)}
                </div>
              </>
            ) : null}
            {msgs.map((m, i) => (
              <div key={i} className={`msg ${m.role === "user" ? "msg-user" : "msg-bot"}${m.error ? " msg-err" : ""}`}>
                {m.role === "user" ? m.content : <Markdown>{m.content}</Markdown>}
                {m.tools && m.tools.length > 0 && <div className="msg-tools">Evidence from {m.tools.join(", ")}</div>}
              </div>
            ))}
            {mutation.isPending && <div className="msg msg-bot" aria-label="The analyst is thinking"><span className="dots"><i /><i /><i /></span></div>}
          </div>
          <form className="ai-input" onSubmit={(e) => { e.preventDefault(); send(text); }}>
            <input ref={field} className="input" value={text} onChange={(e) => setText(e.target.value)} disabled={!!off}
              placeholder={off ? "The analyst is off" : "Ask about an attack, a source, an alert…"} aria-label="Question for the analyst" />
            <button className="btn btn-sm" type="submit" disabled={!!off || mutation.isPending || !text.trim()}>Ask</button>
          </form>
        </section>
      )}
      <button className="fab" onClick={() => setOpen(!open)} aria-expanded={open} aria-label={open ? "Close the analyst" : "Ask the AI analyst"}>
        {/* eslint-disable-next-line @next/next/no-img-element -- inline data URI */}
        <img src={open ? SQUID_LIGHT : SQUID_INK} alt="" />
        <span>{open ? "Close" : "Ask analyst"}</span>
      </button>
    </AnalystContext.Provider>
  );
}
