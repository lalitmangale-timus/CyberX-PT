# Architecture

```
frontend/ (approved mockup HTML/CSS + app.js)  ──HTTP/SSE──▶  backend/app (FastAPI, 127.0.0.1)
   demo mode: no network at all                                 ├─ api/routes.py          typed REST + SSE
   live mode: /api only (same origin)                           ├─ assessments/service.py lifecycle + state machine (single source of truth: assessments.status)
                                                                ├─ assessments/worker.py  5 stages, one worker thread per assessment (isolation boundary)
                                                                │    ├─ security/http_client.py  ScopedClient: every request + redirect re-validated
                                                                │    ├─ assessments/crawler.py   bounded GET-only crawl
                                                                │    ├─ assessments/checks.py    deterministic posture checks
                                                                │    └─ tool_registry/adapters.py fixed-argv tool adapters
                                                                ├─ tool_registry/registry.py detection + preferences (separate from execution)
                                                                ├─ evidence/redact.py     secrets/session redaction
                                                                ├─ reports/csv_export.py  formula-safe CSV
                                                                └─ db.py                  SQLite, versioned migrations
```

## API (all under `/api`; errors are `{"error":{"code","message"}}`)

| Method | Path | Notes |
|---|---|---|
| GET | `/health` | |
| GET | `/assessments?limit&offset` | paginated, newest first |
| POST | `/assessments` | `{target, depth: Quick\|Standard\|Deep, authorization_confirmed: true, authorization_note?}` → 201. 400 invalid, 403 unauthorized or out of policy, 409 another assessment active |
| GET | `/assessments/{id}` | status, stage, progress, scope, authorization record, tool snapshot and run states, counts, website map |
| POST | `/assessments/{id}/pause\|resume\|cancel` | 409 on invalid transitions |
| GET | `/assessments/{id}/events?after&limit` | persisted worker events |
| GET | `/assessments/{id}/stream?after` | SSE of the same events; `event: end` when finished |
| GET | `/assessments/{id}/findings?severity&limit&offset` | each finding includes `evidence_ids` |
| GET | `/assessments/{id}/findings/{fid}` | with evidence items |
| GET | `/assessments/{id}/coverage` | checks, OWASP rollup (version explicit), limitations |
| GET | `/assessments/{id}/report.csv` | 409 until finished |
| GET | `/tools?refresh` | inventory: availability, version, enabled, readiness |
| PUT | `/tools/preferences` | `{enabled:{Name:bool}}`; 409 while an assessment is active |
| POST | `/tools/preferences/reset` | mockup defaults (all except Semgrep) |

## State machine

`queued → running ⇄ paused → completed | partial | cancelled | failed`

* `partial`: finished, but a check failed, the budget ran out or a tool failed. Coverage shows which.
* Pause is honest: it takes effect at the next checkpoint (between requests or tool runs). A running external tool finishes first, and the UI shows "Pausing…" meanwhile.
* After a server restart, assessments that were active are marked `failed` ("Interrupted by a server restart"). Partial results are kept.
* Only one assessment can be active at a time.

## Scope enforcement (security/scope.py, security/http_client.py)

1. Normalize: http/https only; no embedded credentials, whitespace or control characters; IDNA host.
2. Resolve: every address must be global. Exceptions are addresses inside `WS_LAB_NETWORKS`. Link-local and metadata addresses (169.254/16, fe80::/10, fd00:ec2::254) and IPv4-mapped forms are always blocked, and so is the server's own port.
3. Scope is the exact target origin, plus its http/https twin on default ports. Any other origin, subdomain or port is out of scope.
4. Every request and redirect hop gets an origin check, DNS re-resolution and re-validation, and a check of the connected peer address. Out-of-scope redirects are logged and not followed. Environment proxies are ignored.
5. Requests are GET/HEAD only, with no form submission. Links that look state-changing (logout, delete, reset…) and robots.txt-disallowed paths are skipped.
6. Per-depth budgets limit requests, total time, pacing and response size (1 MB), and requests time out after 10 s.

## Persistence

SQLite (WAL) tables: `assessments, events, nodes, findings, evidence, coverage, tool_runs, tool_prefs, tool_status, audit`.
The SQL is portable: TEXT ids and ISO timestamps, with no SQLite-only types beyond `AUTOINCREMENT`, which maps to `SERIAL`/`IDENTITY`.
Migrating to PostgreSQL means swapping `db.py`'s connection for psycopg and translating the `INSERT ... ON CONFLICT` statements (already PostgreSQL-compatible syntax) and `INSERT OR IGNORE`.

## App security

* Bound to loopback by default. A non-loopback bind requires `WS_API_TOKEN` (Bearer; `?token=` only for SSE/CSV GET).
* Host header allowlist (anti DNS-rebinding). Mutating requests need the `X-CyberX-PT: 1` header (CSRF guard; no CORS enabled).
* Response headers include CSP (inline script is allowed because the approved mockup uses inline handlers), X-Frame-Options DENY, nosniff and no-referrer.
* All target-derived text is escaped in the UI, and secrets are redacted before storage.
* Audit table: create, reject, pause, resume, cancel, preference changes, restart recovery.
