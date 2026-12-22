"use client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState } from "react";
import { LiveProvider } from "@/lib/live";
import type { Since } from "@/lib/types";

// The time window every page reads. Remembered per browser; a convenience only.
const SinceContext = createContext<{ since: Since; setSince: (s: Since) => void }>({
  since: "all",
  setSince: () => {},
});
export const useSince = () => useContext(SinceContext);
const SINCE_KEY = "hp.since";

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            // Live data arrives over the WebSocket, which invalidates what it
            // changes (lib/live.tsx). Polling on top of that would only add load.
            staleTime: 60_000,
            refetchOnWindowFocus: false,
            retry: (count, err) => count < 2 && !(err instanceof Error && "status" in err && (err as { status: number }).status < 500),
          },
        },
      }),
  );
  const [since, setSinceState] = useState<Since>("all");
  useEffect(() => {
    try {
      const saved = localStorage.getItem(SINCE_KEY) as Since | null;
      if (saved) setSinceState(saved);
    } catch {
      /* storage blocked: keep the default */
    }
  }, []);
  const setSince = (s: Since) => {
    setSinceState(s);
    try {
      localStorage.setItem(SINCE_KEY, s);
    } catch {
      /* ignore */
    }
  };
  return (
    <QueryClientProvider client={client}>
      <LiveProvider>
        <SinceContext.Provider value={{ since, setSince }}>{children}</SinceContext.Provider>
      </LiveProvider>
    </QueryClientProvider>
  );
}
