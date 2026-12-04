# HEAVEN — WebSentinel compact technical reference

## 1. Purpose and source
This is a condensed architectural and functional reference derived from `Heaven-main(1).md`, not a runnable source-code export. Use with `WebSentinel_V3_External_Tools.html` and `WebSentinel_V3_Claude_Code_Master_Prompt.md`. The approved HTML is the visual source of truth. No CyberX references. Build a standalone defensive web security assessment application for explicitly authorized targets. Do not treat documented HEAVEN capabilities or benchmark claims as verified in the new application.

## 2. Source-derived architecture
HEAVEN README documents Python 3.11+, FastAPI, React/Vite, PostgreSQL with SQLite fallback, REST/WebSocket, JWT RBAC, encrypted credential vault, signed audit logs, and optional LLM providers (Anthropic, OpenAI, Gemini, DeepSeek, local Ollama). Deterministic findings remain the evidence source; AI is advisory. The repository also includes Docker Compose and pytest-based testing. These are reference choices, not mandatory dependencies for every component.

Relevant original repository areas (for traceability; source code not embedded here):

| Area | Original paths |
|---|---|
| UI | `heaven-ui/src/pages/Dashboard.jsx`, `Scans.jsx`, `Findings.jsx`, `FindingDetail.jsx`, `Reports.jsx`, `Settings.jsx` |
| Service and storage | `heaven/api/server.py`, `heaven/db/models.py`, `heaven/db/repository.py`, `heaven/engagement.py` |
| Web inventory | `heaven/recon/web_crawler.py`, `heaven/recon/web_tech.py`, `heaven/vulnscan/url_surface.py` |
| Web posture | `heaven/vulnscan/ssl_scanner.py`, `heaven/vulnscan/misconfig_scanner.py` |
| Assessment taxonomy | `heaven/vulnscan/access_control.py`, `auth_scanner.py`, `api_scanner.py`, `injection_scanner.py`, `logic_scanner.py`, `upload_scanner.py` |
| Confidence and risk | `heaven/vulnscan/calibration.py`, `fp_suppress.py`, `heaven/ai/fp_review.py`, `heaven/utils/cvss.py` |
| Reporting | `heaven/devsecops/evidence.py`, `pdf_report.py`, `retest_report.py`, `diff_finder.py` |
| AI | `heaven/ai/llm_gateway.py`, `local_llm.py`, `heaven/devsecops/ai_remediation.py` |
| Tool availability | `heaven/utils/tool_installer.py`, `heaven/utils/runtime_capabilities.py` |
| Methodology | `docs/methodology/owasp_testing_guide.md`, `heaven/methodology.py` |

## 3. Exact UI requirements
Use the V3 HTML mockup, not a redesigned dashboard. Preserve spacing, colors, typography, responsive layout, light/dark theme and navigation. Exactly five primary pages: Dashboard, Scan, External Tools, Findings, Reports. Keep advanced options collapsed. Use accessible controls and clear empty/error states. Retain animated crawl visualization and progress, driven by real events when available. Demo mode must be explicitly labeled and segregated from real findings.

## 4. External Tools page
Keep all seven named entries, with honest availability and enabled/disabled status, a brief description, and last check. Detect installed versions locally without launching assessment jobs. Missing dependencies must not be presented as ready. Do not auto-install software or run arbitrary commands.

| Tool | Role in the approved UI |
|---|---|
| Nmap | Web service inventory; restrict scope to approved web services |
| Nuclei | Template-based assessment reference; only approved non-destructive posture checks |
| SQLMap | Analyst-controlled lab validation reference; no automated exploitation, extraction or arbitrary public-target operation |
| FFUF | Content discovery reference; use known lab fixtures for integration testing |
| SearchSploit | Offline vulnerability reference lookup; no exploit execution |
| Semgrep | Static analysis of user-provided local source; not URL-only |
| Docker | Isolated local testing environment; not a vulnerability scanner |

Provide import interfaces for analyst-generated reports where live integration is unavailable or inappropriate. Tool-specific output must be normalized, attributed, and never fabricated. Keep higher-risk validation outside the automated workflow, in controlled labs under analyst supervision.

## 5. Assessment scope and workflow
Accept a URL, domain, or explicitly approved IP-based HTTP(S) service. IP is not permission to scan an entire network. Record owner/authorization, allowlisted origins, exclusions, limits, and expiry before any network requests. Recheck redirects and resolved addresses; block metadata, reserved and unauthorized internal services. Local lab access requires a separate explicit policy. Do not follow out-of-scope links or automatically submit forms. Avoid state-changing requests. Apply request budgets, cancellation, timeouts and conservative concurrency. No credential attacks, stealth, persistence, exploit chaining, data extraction, or denial-of-service tests.

Workflow: onboarding -> approved target -> bounded web inventory -> safe posture checks / imported evidence -> analyst review -> findings -> report -> retest. Scan modes Quick, Standard and Deep are UI options; they must never override scope or safety policy. Deep can increase approved inventory coverage, not authorization. Preserve start/pause/resume/stop behavior and display actual progress or an indeterminate state.

## 6. Web security coverage
Use OWASP categories as a reporting taxonomy, including access control, misconfiguration, supply chain, cryptography, injection, design, authentication, integrity, logging/alerting, and exceptional conditions. Also record API, session, cookie, TLS, CORS, CSRF, file upload and business logic review needs. Automated checks should initially focus on non-destructive observable posture (headers, cookie attributes, TLS/certificate configuration, approved inventory). Other categories can be populated by analyst evidence, local lab results or manual review. Distinguish tested, not tested, not applicable and manual review required. A URL alone cannot establish complete OWASP coverage, source-level weaknesses or business-logic correctness.

## 7. Findings and evidence
Proposed normalized record: finding ID, assessment ID, authorized target, title, category, severity, confidence, status, source tool, affected location, sanitized observation, evidence reference, remediation, timestamps, and optional CVE/CWE/CVSS vector. Use calculated CVSS when sufficient evidence exists; otherwise mark unscored or estimated. Version matches are candidates, not confirmed vulnerabilities. Deduplicate without discarding evidence. Redact credentials, tokens, personal data and sensitive response content. Separate candidate, confirmed, false positive, manual review and resolved statuses. AI may summarize or suggest remediation but cannot independently promote a finding to confirmed.

## 8. Reports and persistence
Persist assessment scope, job status, inventory, findings, evidence metadata and report metadata. Export PDF/print and CSV as in V3; include scope, date, method, severity summary, findings, evidence, limitations, manual review items and remediation. Retesting compares like-for-like authorized scope and evidence. Ensure CSV formula injection protection, escaped report rendering and project access isolation. Never describe a failed/skipped check as passed.

## 9. AI and security controls
Optional local Ollama or cloud provider integration for summarization, remediation drafting and analyst review. No API key required for core UI or safe posture assessment. Redact sensitive data before model calls; treat target content and imported tool output as untrusted data, not instructions. No autonomous execution of model-proposed commands. Store secrets outside source control. Use authenticated routes, scoped access, audit logs, and safe output rendering.

## 10. Implementation and acceptance tests
1. Read the V3 HTML and preserve visual structure. Implement the five routes and theme first.
2. Add independent storage and authenticated assessment management, with scope policy and job state transitions.
3. Add bounded safe web inventory/posture checks, real progress events and cancellation; use local fixtures.
4. Add tool availability detection and validated import adapters; make unsupported integrations explicit.
5. Add finding review, evidence, reporting, and optional advisory AI.
6. Test UI navigation, mobile layout, both themes, empty/error states, scope rejection, redirect handling, missing tools, cancellation, evidence redaction, report escaping and persistence. Verify using local controlled fixtures and mock tool outputs. Do not run scans against public sites for acceptance testing.

## 11. Token budget and completion rules
Read this compact file and approved mockup first. Do not require the original 11 MB export for initial development. Do not assume listed paths exist in the new repository. If exact reuse is necessary, request individual relevant source files rather than inventing code or loading the entire export. Work in small phases; inspect only files needed for the current task. Record implemented, tested, pending and unsupported items in a short status file. Do not claim HEAVEN's test counts or accuracy as WebSentinel results.

## 12. Explicit exclusions
No CyberX, general network PT, Active Directory, cloud infrastructure audit, IoT/SCADA, mobile, post-exploitation, lateral movement, or autonomous exploit execution. This document is an optimized design reference, not a copy of HEAVEN source modules.
