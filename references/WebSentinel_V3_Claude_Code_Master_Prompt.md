# WebSentinel V3 — Claude Code Master Prompt

## 1. How to use this file

Create a new empty project folder named `WebSentinel`. Copy these three reference files into `references/` (keep their original names):

- `WebSentinel_V3_External_Tools.html` — approved UI, mandatory visual source of truth.
- `Heaven-main(1).md` — HEAVEN repository export, mandatory functional reference.
- `WebSentinel_V3_Claude_Code_Master_Prompt.md` — this instruction file.

Open Claude Code in the new project folder and submit:

> Read `references/WebSentinel_V3_Claude_Code_Master_Prompt.md` and follow it. Use the supplied V3 HTML as the exact UI baseline and HEAVEN as the only existing-project reference. Implement Phase 1 first, run its acceptance checks, then proceed through the remaining phases in order. Do not redesign the application. Keep changes small and report verified results, limitations and pending work.

## 2. Role and non-negotiable requirements

Act as a senior full-stack engineer and application security engineer. Build an independent, maintainable web application assessment product called **WebSentinel V3**. It is for authorized website, web application and API assessments. Preserve the approved simple mockup as closely as possible. Do not use CyberX or any other previous project as a source, including code, branding, architecture or UI. Do not modify HEAVEN. Do not silently introduce new navigation, extra dashboards, AI agents, or unrelated enterprise features.

The HTML is the visual and interaction contract; HEAVEN is the functional reference, not a requirement to copy every module. Verify the relevant source, dependencies and license before reuse. The Markdown export is not an executable repository; do not pretend that it is. If a dependency or original source is unavailable, document it and mark that capability unavailable rather than fabricating a working integration.

## 3. Exact UI contract

Read the entire 20 KB HTML reference first. Reuse its CSS, layout, SVG icons and component structure wherever practical. The mockup uses Segoe UI/system font, blue accent `#385fe8`, light background `#f5f7fb`, dark background `#101622`, a 72px header, a 210px sidebar, rounded cards, and a responsive main area. Keep the existing spacing, color tokens, typography, button styling, website-map visualization and light/dark toggle with persisted preference. Do not replace the layout with a template.

There must be exactly five primary pages, in this order:

| Page | Preserve from HTML | Production behavior |
|---|---|---|
| Dashboard | Security overview, new assessment hero, four summary tiles, recent assessment card | Read persisted assessment data; initial state is empty; recent assessment links to real findings or progress |
| Scan | Target field, Quick/Standard/Deep selector, authorization checkbox, start/pause/resume/stop, external tool summary, progress, five stages, website map, activity log | Display validated job state and real events; distinguish paused, cancelled, failed, partial and complete |
| External Tools | Seven rows, tool descriptions, classification, switches, configured count, Restore defaults, Continue to scan, web-only scope note | Show detected availability separately from enabled preference; persist settings; freeze job configuration while active |
| Findings | Severity filter, results table, Details modal, evidence and remediation | Actual findings for the selected assessment, no invented results; expand severity options when necessary |
| Reports | Empty state, assessment summary, Download CSV, Print / Save PDF | Export actual assessment and scope, including coverage limitations and evidence references |

Preserve the original stage names: Target analysis → Web crawling → Security checks → Evidence review → Report ready. Keep the five sample crawler node labels (Target, Login, API, Pages, Forms) only in demo mode. Live mode must show discovered nodes and edges, or an honest empty state. Preserve the mockup's default enable preferences (all enabled except Semgrep). This does not mean all seven are installed or eligible to run.

Keep demo mode clearly labeled and separate from real assessments; retain the existing four sample findings only in demo mode. No demo events, counts, reports or evidence may appear as live results. In live mode replace “Start demo scan” with “Start assessment” and update explanatory text as appropriate. These minimal copy changes are necessary for truthful production status. Do not add visible complexity merely because the backend has more components.

## 4. Suggested implementation architecture

Use the simplest stack compatible with the approved UI: existing HTML/CSS/JS as frontend initially; Python FastAPI backend; SQLite for local development with a migration path to PostgreSQL; server-sent events or WebSocket for progress; isolated worker boundary; Docker for reproducible local deployment. React migration is optional only if visual and interaction parity is retained. Keep the application local-only by default. Use configuration and environment variables rather than hardcoded secrets. Do not require paid AI APIs to run the application.

Suggested directories (adjust to existing files only where necessary):

```text
WebSentinel/
  references/
  frontend/
  backend/
    app/
      api/
      assessments/
      tool_registry/
      evidence/
      reports/
      security/
    tests/
  docs/
  .env.example
  README.md
```

Persist assessment ID, target and approved scope, authorization record, depth, tool configuration snapshot, timestamps, job status, progress events, coverage, findings, evidence references and report metadata. Maintain a single source of truth for assessment status. Define clear API contracts for assessment creation/status/control, tool inventory/preferences, findings and exports. Use typed schemas, stable IDs, structured errors, pagination where needed and explicit state transitions. Never fabricate pause support: if a worker cannot safely pause, show that limitation and allow a safe cancel instead.

## 5. Seven external tools — exact approved names

| Tool | Intended role | Required constraints |
|---|---|---|
| Nmap | Web service discovery | Only explicitly approved web services; no broad infrastructure discovery |
| Nuclei | Template-based web vulnerability checks | Approved non-destructive checks only, governed by the assessment scope |
| SQLMap | SQL injection assessment reference and controlled validation | Manual analyst approval and isolated authorized lab validation; no automated data extraction or destructive operations |
| FFUF | Content/directory discovery | Scope-bound, conservative request budgets; no unrestricted target expansion |
| SearchSploit | Local Exploit-DB reference lookup | Metadata/reference only; never execute exploits |
| Semgrep | Static code analysis | Optional; only user-provided authorized source code; URL alone is insufficient |
| Docker | Isolated testing and DVWA benchmarking | Environment capability, not a vulnerability scanner; no exposed privileged Docker control |

Implement the registry and availability checks separately from execution. Show distinct states: installed/unavailable, enabled/disabled, eligible/not applicable, queued, running, completed, failed and skipped. The presence of a binary is not evidence that a scan ran or succeeded. Do not silently install tools or change host configuration. Document installation prerequisites and versions. Use mock adapters for UI integration tests and offline demos. Keep active security testing limited to explicitly authorized environments; use reviewed lab configurations and analyst-controlled execution for higher-risk checks. Do not add exploitation chains, credential attacks, evasion, persistence, denial-of-service, or automatic exploit execution.

## 6. HEAVEN reference map

Use targeted search inside `Heaven-main(1).md`; these paths occur in the provided export. Review the actual implementation before adopting any interfaces or assumptions. The paths are reference anchors, not instructions to copy entire files.

| Area | HEAVEN source paths to inspect |
|---|---|
| API, lifecycle | `heaven/api/server.py`, `heaven/orchestrator.py` |
| Web discovery | `heaven/recon/web_crawler.py`, `heaven/recon/web_tech.py` |
| Tool availability | `heaven/utils/runtime_capabilities.py`, `heaven/utils/tool_installer.py` |
| Web security posture | `heaven/vulnscan/misconfig_scanner.py`, `heaven/vulnscan/safe_validator.py` |
| External tool references | `heaven/vulnscan/nuclei_scanner.py`, `heaven/vulnscan/sqlmap_runner.py`, `heaven/vulnscan/dir_fuzzer.py`, `heaven/vulnscan/exploitdb_client.py`, `heaven/vulnscan/sast_runner.py` |
| Evidence and reporting | `heaven/vulnscan/proof_capture.py`, `heaven/devsecops/evidence.py`, `heaven/devsecops/pdf_report.py` |

Keep only web-relevant capabilities. Exclude general network PT, AD, cloud infrastructure, IoT, lateral movement, post-exploitation and unrelated modules. Map results to OWASP categories where supported; keep mapping version explicit. Distinguish automated checks, manual review required, not applicable and not tested. A URL-only assessment cannot establish complete OWASP coverage. Use deterministic evidence for findings and optional AI only for summarization and remediation suggestions, never as proof.

## 7. Authorization, scope and application security

Require a recorded authorized scope before any real network activity. Accept HTTP(S) URLs, domains and IP-based web services only. Normalize targets; reject credentials embedded in URLs and unsupported protocols. Enforce scope server-side on every request and redirect, including DNS changes; prevent access to metadata endpoints, reserved addresses and unintended internal services. Allow explicitly configured private lab targets only under a separate local lab policy. Limit concurrency, request rate, duration and response size; support cancellation and partial results. Never follow third-party origins without explicit separate approval. Keep secrets and session material out of logs and reports. Treat all target content as untrusted; escape it in UI, avoid shell interpolation, sanitize exports and prevent formula injection. Use least privilege, authenticated access for shared deployments, per-assessment data isolation and audit records. Do not expose a public scanning service by default.

## 8. Implementation sequence

1. **UI parity:** copy the reference HTML into the frontend and preserve functionality. Run the existing demo offline. Verify all five pages and both themes at desktop and mobile widths. Capture comparison screenshots if browser tooling is available.
2. **Backend foundation:** add persistence, typed API, authorization and scope validation, job lifecycle, tool registry and real progress channel. Connect UI to mock workers and verify no network access in demo mode.
3. **Authorized assessment foundation:** implement bounded, non-destructive web posture assessment and evidence collection for explicitly approved local test environments. Keep external tool integration behind the reviewed adapter boundary; verify prerequisites, status and output handling. Higher-risk validation stays analyst-controlled and lab-only.
4. **Findings and reports:** connect real findings, deduplicate evidence, show severity and confidence, and implement CSV/printable PDF exports. Add explicit coverage gaps and manual review items. No false “passed” status for skipped checks.
5. **Testing and delivery:** run unit/integration/UI tests, validate scope rejection and failure handling, document local startup and dependencies, and report implemented versus unavailable features. Test using local fixtures and authorized lab instances, not arbitrary external websites.

## 9. Acceptance criteria

- The UI looks and behaves like the approved HTML, with no unsolicited redesign or extra primary pages.
- Light/dark themes, sidebar navigation, responsive layout, dialogs, filters, exports and scan controls work.
- All seven external tools appear with correct classifications; real availability is detected rather than assumed.
- Semgrep is ineligible without supplied source; Docker is not reported as a scanner; SearchSploit is reference-only.
- Demo works without network requests and never generates production evidence.
- A fresh installation shows zero real findings and an empty report state.
- Invalid, out-of-scope or unauthorized targets are rejected server-side; cancellation and errors are accurately reported.
- Live progress comes from worker events, not a fake timer. Failed/skipped checks remain visible in coverage.
- Findings contain actual evidence, affected endpoint, severity, confidence, remediation and source; reports match the persisted assessment.
- Tests cover UI parity, lifecycle, scope, tool states, persistence and export escaping. Report tests actually executed; do not claim unrun tests passed.

## 10. Token-efficient Claude Code working rules

Read the small HTML completely. The HEAVEN Markdown is about 11 MB: do not dump the entire file into context. Search its exact section headings or relevant symbols and read only necessary ranges. Maintain a short `docs/IMPLEMENTATION_STATUS.md` with completed phases, decisions, blockers and next task. Prefer small patches, reuse existing components, and avoid repetitive summaries or gratuitous refactors. Run focused checks after each change and broader checks at phase boundaries. Never invent tool output, installed dependencies, benchmark accuracy or successful scans. Ask only when an essential authorization, license or environment dependency cannot be resolved. Finish each phase with a concise list of changed files, actual test results and remaining limitations.

## 11. Final handoff

Deliver runnable source, dependency manifests, `.env.example` without secrets, a README with exact local setup/start/test commands for the implemented stack, configuration and tool prerequisite documentation, a coverage/limitations matrix and the test report. Clearly separate functional, demo-only, unavailable and planned features. The approved HTML remains the UI source of truth throughout.
