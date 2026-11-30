# CyberX-PT (Optimus CyberX)

React + TypeScript + Vite web app built from `CyberX-PT_Mockup_Final.html`.
All data is synthetic and every scan is a client-side simulation.

## Run

```bash
npm install
npm run dev       # runs BOTH the web app (5173) and the tool backend (8787)
npm run web       # web app only
npm run server    # backend only
npm run build     # production build in dist/
```

Open http://localhost:5173. Vite proxies `/api` to the backend on 127.0.0.1:8787.

## System Health — real tool execution

The **System Health** page detects and runs external pentest tools
(nmap, nuclei, sqlmap, ffuf, searchsploit, semgrep, docker) found on the
machine's PATH, and streams their live output into the UI.

- Tool registry + argument templates: `server/tools.mjs`
- Detection, run/stream/stop API, safeguards: `server/index.mjs`
- API: `GET /api/health`, `POST /api/scan/start`, `GET /api/scan/:id/stream` (SSE), `POST /api/scan/:id/stop`

**Safety model — authorized use only.** Every run requires `authorized: true`
(the UI has a required confirmation checkbox); the backend rejects anything else.
Targets are passed as argv elements (never a shell string), a leading `-` is
rejected so a target can't be read as a flag, each scan has a 5-minute timeout,
and concurrency is capped. Only test systems you own or have written permission
to assess.

## Structure

```
src/
  main.tsx, App.tsx        entry + routes (/dashboard, /inventory, /scan/sast, /scan/dast,
                           /findings, /agents, /report, /settings)
  styles.css               consolidated theme (dark/light tokens on :root / [data-theme=light])
  context/UiContext.tsx    theme (persisted), toast, modal
  context/ScanContext.tsx  SAST/DAST simulation state machine (survives page changes)
  components/              Layout, Sidebar, Charts (Donut/Legend/Ring/Trend), AssetDetail
  pages/                   one file per screen; Scan.tsx serves both SAST and DAST
  data/                    assets, findings, agents — swap these for API calls later
```

## Connecting a real backend

The `src/data/*` modules are the only data sources. Replace them with fetch calls
(e.g. a `src/api/` layer + React Query), and replace the tick reducer in
`ScanContext.tsx` with polling or a WebSocket from the real scan runner.

## Deploying

Routes use the browser history API, so the host must serve `index.html` for unknown
paths (SPA fallback), e.g. Netlify `_redirects`, Vercel rewrites or nginx `try_files`.
