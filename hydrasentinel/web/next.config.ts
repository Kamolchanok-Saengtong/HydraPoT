import type { NextConfig } from "next";

// Production: a static export (web/out) that FastAPI serves at /app
// (api/api_server.py). Every page loads its data in the browser from /api/v1 and
// /ws/events, so no Node process runs in production.
//
// Development (`npm run dev`): the same pages on :3000, with /api, /ws and /_hp
// proxied to the dashboard backend. Start it with `hp --dashboard --foreground`,
// or point HP_BACKEND somewhere else.
const backend = process.env.HP_BACKEND ?? "http://127.0.0.1:8050";
const isDev = process.env.NODE_ENV === "development";

const config: NextConfig = {
  basePath: "/app",
  trailingSlash: true,
  reactStrictMode: true,
  ...(isDev
    ? {
        async rewrites() {
          return ["/api/:path*", "/ws/:path*", "/_hp/:path*", "/assets/:path*"].map((source) => ({
            source,
            destination: `${backend}${source}`,
            basePath: false as const,
          }));
        },
      }
    : { output: "export" as const }),
};

export default config;
