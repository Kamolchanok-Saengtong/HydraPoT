"use client";
// A new or escalated alert announces itself on whatever page the analyst is on.
// It stays 12 s (hover keeps it), and a click opens it in Investigation.
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { useLive } from "@/lib/live";
import type { Alert } from "@/lib/types";
import { Severity } from "./ui";

export function AlertToast() {
  const { lastAlert } = useLive();
  const router = useRouter();
  const [shown, setShown] = useState<Alert | null>(null);
  const hover = useRef(false);
  useEffect(() => {
    if (!lastAlert || lastAlert.state === "closed") return;
    setShown(lastAlert);
    const t = setInterval(() => { if (!hover.current) { setShown(null); clearInterval(t); } }, 12_000);
    return () => clearInterval(t);
  }, [lastAlert]);
  if (!shown) return null;
  return (
    <button className="toast" role="alert"
      onMouseEnter={() => { hover.current = true; }} onMouseLeave={() => { hover.current = false; }}
      onClick={() => { setShown(null); router.push(`/investigate/?alert=${encodeURIComponent(shown.alert_key)}`); }}>
      <Severity value={shown.severity} />
      <span><b>{shown.title ?? shown.alert_rule ?? "New alert"}</b>
        <span className="s">{shown.distinct_sources ?? 1} source(s) · click to investigate</span></span>
    </button>
  );
}
