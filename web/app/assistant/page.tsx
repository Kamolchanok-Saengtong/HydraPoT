"use client";
// Assistant: the AI security analyst (api/assistant.py). It reads the capture
// data through its own read-only tools; nothing here sends the API key anywhere.
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { PageHead } from "@/components/ui";
import { api } from "@/lib/api";

interface Msg { role: "user" | "assistant"; content: string; tools?: string[]; error?: boolean }

const STARTERS = [
  "What did the attackers do in the last 24 hours?",
  "Which source IP is the most dangerous and why?",
  "Summarise the open alerts.",
  "Were any files downloaded? From where?",
];

function toolName(t: unknown): string {
  if (typeof t === "string") return t;
  if (t && typeof t === "object") {
    const o = t as Record<string, unknown>;
    return String(o.name ?? o.tool ?? "tool");
  }
  return "tool";
}

export default function AssistantPage() {
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [text, setText] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const ask = useMutation({
    mutationFn: (q: string) => api.ask(q, msgs.filter((m) => !m.error).map(({ role, content }) => ({ role, content }))),
    onSuccess: (r) => setMsgs((m) => [...m, r.error || r.unavailable
      ? { role: "assistant", content: r.error || "The analyst is not configured. Set an API key for it in .env.", error: true }
      : { role: "assistant", content: r.answer, tools: (r.tools ?? []).map(toolName) }]),
    onError: (e) => setMsgs((m) => [...m, { role: "assistant", content: e.message, error: true }]),
  });
  useEffect(() => end.current?.scrollIntoView({ block: "end" }), [msgs, ask.isPending]);

  const send = (q: string) => {
    q = q.trim();
    if (!q || ask.isPending) return;
    setMsgs((m) => [...m, { role: "user", content: q }]);
    setText("");
    ask.mutate(q);
  };

  return (
    <>
      <PageHead title="Assistant" sub="Ask the AI analyst about what attackers did">
        {msgs.length > 0 && <button className="btn btn-ghost" onClick={() => setMsgs([])}>New chat</button>}
      </PageHead>
      <div className="chat" style={{ marginTop: 16 }}>
        <div className="chat-log" aria-live="polite">
          {msgs.length === 0 && (
            <div className="stack" style={{ gap: 10 }}>
              <div className="muted">The analyst reads the capture database with read-only tools. Try:</div>
              <div className="chips">{STARTERS.map((s) => <button key={s} className="chip" onClick={() => send(s)}>{s}</button>)}</div>
            </div>
          )}
          {msgs.map((m, i) => (
            <div key={i} className={`msg msg-${m.role}${m.error ? " msg-error" : ""}`}>
              <div style={{ whiteSpace: "pre-wrap" }}>{m.content}</div>
              {m.tools && m.tools.length > 0 && (
                <div className="mono muted" style={{ fontSize: "0.68rem", marginTop: 6 }}>looked at: {[...new Set(m.tools)].join(", ")}</div>
              )}
            </div>
          ))}
          {ask.isPending && <div className="msg msg-assistant muted">Thinking…</div>}
          <div ref={end} />
        </div>
        <form className="chat-input" onSubmit={(e) => { e.preventDefault(); send(text); }}>
          <textarea className="textarea" rows={2} value={text} placeholder="Ask about sessions, sources, alerts…"
            aria-label="Question" onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(text); } }} />
          <button className="btn" type="submit" disabled={ask.isPending || !text.trim()}>Send</button>
        </form>
      </div>
    </>
  );
}
