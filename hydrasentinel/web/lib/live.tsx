"use client";
// One WebSocket to /ws/events for the whole dashboard, shared by every page.
//
//   event   a command an attacker just typed  -> kept in a rolling buffer (Live
//           Feed), and the pages that count commands are told to refresh
//   alert   an alert was raised or changed    -> alert and investigation views refresh
//   status  a component went up or down        -> the sidebar status panel
//
// Refreshes are throttled: under a burst of traffic each query refetches at most
// once per REFRESH_MS rather than once per command. A dropped connection
// reconnects with backoff and refreshes everything once it is back, so nothing
// typed while it was away is missed.
import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { Alert, Component, LiveCommand } from "./types";

const BUFFER = 500;
const REFRESH_MS = 4000;
const COMMAND_QUERIES = [["views"], ["overview"], ["series"], ["feed"], ["sessions"], ["queue"], ["mitre"], ["iocs"], ["source"]];
const ALERT_QUERIES = [["views"], ["alerts"], ["investigation"], ["detections"]];

export type LinkState = "connecting" | "live" | "reconnecting";

interface Live {
  state: LinkState;
  commands: LiveCommand[];      // newest first
  components: Component[] | null;
  lastAlert: Alert | null;
  paused: boolean;
  setPaused: (p: boolean) => void;
}

const LiveContext = createContext<Live | null>(null);

export function useLive(): Live {
  const ctx = useContext(LiveContext);
  if (!ctx) throw new Error("useLive outside LiveProvider");
  return ctx;
}

function socketUrl(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws/events`;
}

export function LiveProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const [state, setState] = useState<LinkState>("connecting");
  const [commands, setCommands] = useState<LiveCommand[]>([]);
  const [components, setComponents] = useState<Component[] | null>(null);
  const [lastAlert, setLastAlert] = useState<Alert | null>(null);
  const [paused, setPausedState] = useState(false);
  const pausedRef = useRef(false);
  // Auto-refresh off: the socket keeps streaming, pages stop reloading.
  // Turning it back on catches every page up at once.
  const setPaused = useCallback((p: boolean) => {
    pausedRef.current = p;
    setPausedState(p);
    if (!p) qc.invalidateQueries();
  }, [qc]);
  const pending = useRef<Set<string>>(new Set());
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retry = 0;
    let closed = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const flush = () => {
      timer.current = null;
      for (const key of pending.current) qc.invalidateQueries({ queryKey: [key] });
      pending.current.clear();
    };
    const refresh = (keys: string[][]) => {
      if (pausedRef.current) return;
      for (const k of keys) pending.current.add(k[0]);
      timer.current ??= setTimeout(flush, REFRESH_MS);
    };

    const connect = () => {
      setState(retry === 0 ? "connecting" : "reconnecting");
      ws = new WebSocket(socketUrl());
      ws.onopen = () => {
        if (retry > 0) qc.invalidateQueries();     // catch up on anything missed while away
        retry = 0;
        setState("live");
      };
      ws.onmessage = (e) => {
        let msg: { type?: string; [k: string]: unknown };
        try {
          msg = JSON.parse(e.data);
        } catch {
          return;
        }
        if (msg.type === "event") {
          const { type: _t, ...row } = msg;
          setCommands((prev) => [row as LiveCommand, ...prev].slice(0, BUFFER));
          refresh(COMMAND_QUERIES);
        } else if (msg.type === "alert") {
          const { type: _t, ...row } = msg;
          setLastAlert(row as unknown as Alert);
          refresh(ALERT_QUERIES);
        } else if (msg.type === "status" && Array.isArray(msg.components)) {
          setComponents(msg.components as Component[]);
        }
      };
      ws.onclose = (e) => {
        if (closed) return;
        // 1008: the server refused the session. Reconnecting cannot fix that.
        if (e.code === 1008) {
          window.location.assign(`/_hp/login?next=${encodeURIComponent(window.location.pathname)}`);
          return;
        }
        retry += 1;
        setState("reconnecting");
        reconnectTimer = setTimeout(connect, Math.min(30000, 1000 * 2 ** Math.min(retry, 5)));
      };
    };
    connect();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (timer.current) clearTimeout(timer.current);
      ws?.close();
    };
  }, [qc]);

  const value = useMemo(
    () => ({ state, commands, components, lastAlert, paused, setPaused }),
    [state, commands, components, lastAlert, paused, setPaused],
  );
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}
