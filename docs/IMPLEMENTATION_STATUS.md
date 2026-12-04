# Implementation status

_Last updated: 2026-12-02_

## Phases

| Phase | Status | Acceptance evidence |
|---|---|---|
| 1. UI parity | Done | `test_ui_parity.py`: demo pages are pixel-identical to the mockup (5 pages × light/dark × 1366/390 px) and the demo scan flow matches. Zero network requests. Screenshots are in `docs/screenshots/`. |
| 2. Backend foundation | Done | FastAPI, SQLite and typed schemas; authorization and scope policy; state machine; tool registry; SSE progress from persisted worker events. Covered by `test_lifecycle.py` and `test_scope.py`. |
| 3. Authorized assessment foundation | Done (lab-validated) | Bounded GET-only crawler and posture checks against the local lab fixture. FFUF, Nuclei and SearchSploit adapters were run for real against the fixture (`test_real_tools.py`). |
| 4. Findings and reports | Done | Dedupe, evidence, redaction, confidence, coverage with OWASP Top 10:2025 rollup and limitations, formula-safe CSV, print/PDF via browser. |
| 5. Testing and delivery | Done | README, `.env.example`, Dockerfile and compose (container smoke-tested), docs, test report. |

## Decisions

* **User-requested deviation (2026-12-02):** the "External security tools" card was removed from the Scan page in both modes. Tools are managed on the External Tools page, and per-run tool states remain in the API and CSV report. The parity tests strip that card from the reference before comparing.
* The frontend keeps the mockup's HTML/CSS verbatim. The mockup's script moved to `app.js` with its demo logic unchanged; live mode branches from the same render functions.
  The only additive CSS is `main{min-width:0}`, evidence `<pre>`, `.Info` colour and the mode-tag cursor. Parity tests confirm demo pixels are unchanged.
* Mode switch: the existing header tag ("Demo mode" / "Live mode") is clickable. It is live when served by the backend and always demo from `file://`. There is no new navigation.
* Live tiles: Assessments, Pages discovered, High / Critical, Medium / Low. Showing only "Medium" and "Low" would hide real High findings.
* Live copy changes: "Start assessment", the explanatory notes and the External Tools availability text. These are needed for truthful status.
* Single active assessment at a time. The worker runs in-process on a thread behind the Job/ScopedClient/adapter boundary, so it can move to a separate process later.
* Pause is checkpoint-based (between requests or tool runs) and is described as such in the UI ("Pausing…").
* SQLMap is never executed. Semgrep is not applicable to URL-only assessments. Docker is detection only.
* Tool findings are always `candidate`. Built-in deterministic observations are `confirmed`.

## Blockers / unavailable

* `Heaven-main(1).md` (the 11 MB export) was **not present** in the workspace. Only the compact `HEAVEN_WebPT_Optimized.md` reference was supplied and used, and no HEAVEN source code was copied.
* Nmap is not installed on the development machine. Its adapter is implemented and parser-tested with mock output only.
* SearchSploit runs through a Git Bash `.CMD` wrapper, and a single lookup can take minutes, so lookups are capped at 180 s.

## Next tasks

1. Analyst report import (SQLMap / Nuclei JSON) with attribution.
2. Source upload for Semgrep (local, authorized code only).
3. DVWA benchmark run with documented, reproducible results.
4. Optional: separate worker process, PostgreSQL, multi-user auth.

## V4: advisory AI / ML integration (2026-12-02)

The existing application was upgraded in place; it was not rebuilt.
* The database gets an additive migration (`user_version` 1 → 2, new `ai_*` tables only). The pre-upgrade database was backed up to `data/websentinel.pre-v4.bak.db`.
* One nav page was added, **AI Intelligence**, plus contextual AI actions on the Dashboard, Scan, Findings and Reports pages.
* The scan pipeline, the seven tool adapters and the demo mode are unchanged. The five original demo pages are still pixel-identical to the mockup.

Full status, controls, HEAVEN reuse vs independent work, and limitations: [AI_INTEGRATION_STATUS.md](AI_INTEGRATION_STATUS.md).

V4 next tasks:
1. Exercise the cloud adapters with real keys in an approved project.
2. Provide a safe (non-pickle) export of HEAVEN ML models if they become available.
3. Benchmark AI review quality on a labelled lab dataset.
