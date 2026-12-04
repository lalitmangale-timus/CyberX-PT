# Coverage and limitations matrix

## Feature status

| Area | Status | Notes |
|---|---|---|
| Five-page UI (Dashboard, Scan, External Tools, Findings, Reports), light/dark, responsive | **Functional** | Demo mode is pixel-identical to the approved mockup (automated comparison) |
| Demo simulation, four sample findings, sample map nodes | **Demo-only** | No network requests; never written to the database |
| Authorization record + server-side scope policy + lab policy | **Functional** | See ARCHITECTURE.md |
| Assessment lifecycle: start / pause / resume / stop, persisted state, restart recovery | **Functional** | Pause takes effect between requests |
| Live progress (SSE from persisted worker events), five stages, live website map | **Functional** | |
| Bounded GET-only crawler (robots.txt, unsafe-link skipping, depth budgets) | **Functional** | No JavaScript rendering (SPA routes not discovered) |
| Built-in posture checks (headers, cookies, CORS, transport/TLS, errors, listing, forms, SRI, disclosure) | **Functional** | Validated against the local lab fixture |
| TLS certificate/protocol check | **Functional** | Lab-tested with a self-signed HTTPS fixture (untrusted certificate → High finding, assessment continues with a recorded limitation) |
| Findings with evidence, severity, confidence, source, remediation, dedupe, redaction | **Functional** | |
| Coverage per check + OWASP Top 10:2025 rollup + limitations | **Functional** | |
| CSV export (formula-safe) and Print / Save PDF (browser print of the report page) | **Functional** | No server-generated PDF file |
| Tool registry: detection, versions, preferences, frozen snapshot, per-run states | **Functional** | |
| FFUF adapter + content-signature verification | **Functional** | Real run against the lab fixture (see TEST_REPORT.md) |
| Nuclei adapter (vetted GET/HEAD-only templates) | **Functional** | Real run against the lab fixture; Quick depth hits its 120 s limit → reported as partial |
| SearchSploit adapter | **Functional** | Real run against the lab fixture, see the test report |
| Nmap adapter | **Unavailable on this machine** | Implemented and parser-tested with mock output; Nmap not installed |
| SQLMap | **Analyst-only by design** | Never executed automatically |
| Semgrep (source upload + SAST) | **Planned** | Shown as "Source required"; URL-only assessments cannot use it |
| Docker | **Environment capability** | Detection only; Dockerfile/compose for CyberX PT itself |
| DVWA benchmarking | **Planned** | Instructions in TOOLS.md; no benchmark results claimed |
| Import of analyst-generated tool reports | **Planned** | |
| Authenticated scanning, multi-user RBAC, per-user isolation | **Planned** | Single local user; optional API token |
| Optional AI summarization | **Not implemented** | Not required; would be advisory only |
| PostgreSQL | **Planned** | SQLite now; portable schema |

## What an assessment can and cannot establish

| OWASP Top 10:2025 | Automated (non-destructive) | Needs manual review or other inputs |
|---|---|---|
| A01 Broken Access Control | — | Authorization/IDOR (authenticated testing); CSRF on POST forms flagged for review |
| A02 Security Misconfiguration | CSP, framing, nosniff, Referrer-Policy, CORS, directory listing, version disclosure, sensitive files (FFUF), Nuclei misconfig/exposure | |
| A03 Software Supply Chain Failures | Version disclosure → SearchSploit references (candidates) | Dependency inventory needs source/SBOM |
| A04 Cryptographic Failures | HTTPS availability/redirect, HSTS, TLS certificate/protocol, credential forms over HTTP | Cipher-suite review; data-at-rest |
| A05 Injection | **Not tested**: no payloads are sent | SQLMap is analyst-only in a lab; Semgrep needs source |
| A06 Insecure Design | — | Business logic, file upload handling (flagged when upload forms are found) |
| A07 Authentication Failures | Cookie Secure/HttpOnly/SameSite | Login, session and lockout testing (flagged when login forms are found); no credentials are ever tried |
| A08 Software or Data Integrity Failures | Third-party scripts without SRI | CI/CD and update integrity |
| A09 Security Logging and Alerting Failures | **Not tested**: not observable externally | |
| A10 Mishandling of Exceptional Conditions | Stack traces / DB errors in responses (including a not-found probe) | Fault-injection testing |

"No issue observed" means the check ran on the sampled responses without detecting the issue. It is **never** a pass.
Skipped, failed and unreached checks stay visible in coverage and in the CSV.
