# HydraSentinel web (Next.js)

The new dashboard. It shows the same data as the Dash dashboard, and every page
updates within about a second of an attacker typing a command. `PRODUCT.md` at the
repo root says who it is for and the principles the design follows.

## How it fits

```
browser ──https──> Caddy :8443 ──> FastAPI (api/api_server.py)
                                    ├─ /app/        this app, static files from hydrasentinel/web/out
                                    ├─ /api/v1/...  data (operator cookie + CSRF header)
                                    ├─ /ws/events   one WebSocket: event / alert / status
                                    └─ /            the classic Dash dashboard
```

- **No Node process in production.** `npm run build` writes a static export to
  `out/`, and FastAPI serves it at `/app`. If `out/` is missing, `/app`
  explains how to build it.
- **Login** is the dashboard's existing login (`/_hp/login`). The browser never holds
  the API key: `/api/v1` accepts the operator session cookie, and writes also need
  the `X-HP-CSRF` header from `/_hp/session`.
- **Real time:** `lib/live.tsx` opens `/ws/events` once. A new command is added to the
  Live terminal straight away and marks the summary queries stale; an alert does the same
  for the investigation queries. The socket reconnects with backoff.

## Build

```bash
cd hydrasentinel/web
npm ci
npm run build        # -> out/, served at https://localhost:8443/app/
```

Restart the dashboard afterwards (`hp --dashboard-stop && hp --dashboard`).

## Develop

```bash
hp --dashboard --foreground          # backend on 127.0.0.1:8050
cd hydrasentinel/web && npm run dev                # http://localhost:3000/app/
```

`next dev` forwards `/api`, `/ws`, `/_hp` and `/assets` to `HP_BACKEND`
(default `http://127.0.0.1:8050`). Sign in once at
`http://localhost:3000/_hp/login`.

`npm run typecheck` runs TypeScript only.

## Where things are

| Path | What it is |
|---|---|
| `app/<page>/page.tsx` | one page each: Overview (`app/page.tsx`), live, investigate, intel, mitre, soar, database |
| `app/globals.css` | the whole design system: tokens, components, layout |
| `components/AiWidget.tsx` | the AI analyst, a panel over every page; `useAnalyst().ask()` opens it with a question |
| `components/SessionSheet.tsx` | the session and source drill-down panels, `useDrilldown()` |
| `lib/api.ts` | every request the app makes |
| `lib/live.tsx` | the WebSocket and what each message refreshes |
| `lib/types.ts` | the JSON shapes of `/api/v1` |
| `lib/format.ts` | colours and labels, copied from `hydrasentinel/theme.py` |
| `components/` | sidebar, shared building blocks (`ui.tsx`), charts, the new-alert toast |

Not ported yet: operator account management. Use the classic dashboard (`/`) for that.
