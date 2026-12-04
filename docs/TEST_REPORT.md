# Test report

Executed on 2026-12-02, Windows 11, Python 3.12.10, Playwright 1.55.0 (installed Edge/Chromium).
Every network test targeted **only** the local lab fixture on 127.0.0.1 (`tests/fixtures/lab_server.py`), allowed through `WS_LAB_NETWORKS=127.0.0.1/32`. No public site was scanned.

## Full suite: `pytest tests -v`

**59 passed, 2 skipped** (the two opt-in real-tools and real-model tests are run separately below) in 83 s. The V3 baseline before V4 was 37 passed, 1 skipped; all of those still pass. Raw log: [test_run.log](test_run.log).

| File | Tests | Covers |
|---|---|---|
| test_ui_parity.py | 5 | The new AI nav entry is hidden only for the comparison, and the five original demo pages are pixel-identical to the approved mockup: 5 pages × light/dark × 1366 px/390 px, plus the full demo scan flow, findings table and Details modal. Zero network requests in demo mode. |
| test_ui_live.py | 2 | Live mode end to end in a real browser against the real server: empty fresh install; 7 tool rows with detected availability; switch persistence and Restore defaults; refusal without the authorization tick; real stage progress, website map and activity log; tool run states; severity filter; evidence modal with redaction; coverage; CSV download; dark theme persisted across reload; no horizontal scroll at 390 px; no JS errors. Demo mode served by the backend makes zero `/api` calls. |
| test_lifecycle.py | 11 | Fresh install is empty. Rejections (unauthorized, protocol, credentials, metadata, private without lab policy, server self-target, DNS failure, bad depth, missing CSRF header, bad Host header). Full Standard assessment: GET/HEAD only; robots.txt and logout/delete links never requested; off-site redirect not followed; 11 expected finding types with correct severities; deduplication; evidence on every finding; session cookie value redacted; mock tool output labelled; complete coverage with no "passed" wording; stage events in order; SSE replay; CSV matches the database and is formula-safe. Also: CSV formula injection from target content; pause (no requests while paused) / resume / cancel with partial results kept; invalid transitions (409); configuration frozen while active; unreachable target → `failed`; preferences persist and reset; missing tool → not installed; persistence and restart recovery; HTTPS lab with a self-signed certificate (High finding, assessment continues, limitation recorded). |
| test_scope.py | 16 | Target normalization; private, metadata, IPv4-mapped and self-port blocking; allowlist; scope origins; redaction; CSV cell escaping; **connected peer re-validated even if the DNS check is fooled**; out-of-scope URL refused before sending; request budget; non-GET methods refused. |
| test_ai.py | 21 | V4 advisory AI with mocked providers. Covers status states, with GPU offload never inferred. All 6 features complete while scan tables stay byte-identical. Also covers: cache; malformed, invented-ID and unreferenced-fact rejection; timeout with retries and no silent fallback; unavailable model; cancel; explicit rule-based output labelled "not AI"; cloud admin toggle plus per-project consent; untrusted endpoint; key masking (not in the DB); redaction and prompt injection; cross-project isolation; active-assessment refusal; human review history and edit; CSV opt-in that is formula-safe; coverage denominators; risk ordering; no unsafe ML loading; feature toggles; CSRF; synthetic connection test; restart recovery; Anthropic SDK call shape and refusal. |
| test_ui_ai.py | 1 | Real browser against the real server with a mocked model. Covers: 6 nav entries; dashboard AI indicator; AI Intelligence page (status, offload "unknown", ML unavailable, collapsed advanced settings, synthetic test, coverage analysis with real tokens, human review); Scan post-assessment card; Findings AI Review / Suggested Fix with evidence refs; Reports editable summary included in the CSV; dark theme; 390 px with no horizontal scroll; no JS errors. |
| test_tool_adapters.py | 3 | Fixed, conservative argv for Nmap, Nuclei, FFUF and SearchSploit; parsers normalize output and discard out-of-scope results; a timeout or cancel kills the whole process tree of a `.cmd` wrapper; shell metacharacters are refused for batch wrappers. |

## Real installed tools vs the lab fixture: `WS_RUN_REAL_TOOLS=1 pytest tests/test_real_tools.py -s`

**1 passed** in 339 s (Quick depth). Raw log: [real_tools_run.log](real_tools_run.log).

| Tool | Real outcome reported by CyberX PT |
|---|---|
| Nmap | `not_installed` ("'nmap' not found on PATH") |
| Nuclei v3.11.1 | `failed`: time limit of 120 s reached, 2 partial results kept ("Missing Cookie SameSite Strict", "Missing Subresource Integrity"). 2,678 vetted GET/HEAD-only templates selected, 635 rejected. |
| FFUF 2.3.0 | `completed`: 3 paths discovered. `/.git/HEAD` verified by content signature → "Git repository metadata exposed". |
| SearchSploit | `completed`: 2 lookups (LabHTTPd 1.2.3, PHP 7.4.3), 0 references, 1 timed out (180 s; Git Bash wrapper) |
| SQLMap / Semgrep / Docker | `analyst_only` / `disabled` / `environment_only` (never executed) |

Assessment status: `partial`, correctly, because a tool hit its time limit. The target saw only GET and HEAD requests.

## Real local model: `WS_RUN_REAL_AI=1 WS_OLLAMA_MODEL=qwen3.5:9b pytest tests/test_ai_real.py -s`

**1 passed** in 62 s on synthetic lab data. Raw log: [real_ai_run.log](real_ai_run.log).

| Step | Result |
|---|---|
| Synthetic connection test | OK, 52 in / 14 out tokens |
| Evidence review | Completed in 15.0 s, 607 in / 491 out tokens |
| Coverage analysis | Completed in 31.6 s, 4,730 in / 907 out tokens |

Ollama reported the placement as 85% GPU / 15% CPU (`/api/ps`). Findings were unchanged.

Cloud providers were not tested against real services; no keys were used.

## Defects found by testing and fixed

0. (V4) Cookie redaction removed `Set-Cookie` attributes, so the real model could not judge the evidence. It now redacts the values only.
0. (V4) The cache lookup was ambiguous when two results finished in the same second. It now orders by insertion as well.


1. **Nuclei sent POST and DELETE requests** to the target, even with intrusive tags excluded. Fix: a static template vetting step passes Nuclei an explicit allowlist of GET/HEAD-only templates without payloads, fuzzing, OAST or code. Re-run: the target saw only GET/HEAD. The lab fixture now also logs OPTIONS, TRACE and other methods.
2. **Worker hang on tool timeout**: killing a `.cmd` wrapper left a `bash.exe` grandchild holding the pipes. Fix: process-tree kill (`taskkill /T`, or `killpg` on POSIX) plus a pipe-abandon fallback. Regression test added.
3. **Untrusted TLS certificate aborted the assessment** as "unreachable". Fix: the TLS check runs before the first request; an untrusted certificate becomes a High finding and a recorded limitation.
4. **Activity log could miss the final events** when the stream closed at completion. Fix: REST catch-up of events after `lastSeq`.
5. Live tables could force horizontal scroll on mobile. Fix: additive `main{min-width:0}`; parity tests confirm demo pixels are unchanged.
6. The test harness hit a Playwright 1.49 driver crash on context teardown; resolved by upgrading to 1.55.0.

## Container smoke test

`docker build` and `docker run` (read-only rootfs, `--cap-drop ALL`, no-new-privileges, non-root, loopback-published): `/api/health` OK, UI served (200), all tools honestly "Not installed", loopback target rejected without a lab policy.

## Not tested

* Nmap against a real service (not installed).
* A complete (non-time-limited) Nuclei run; Standard/Deep allow 300/600 s.
* DVWA benchmark; no accuracy claims are made.
* Non-Windows hosts (the POSIX process-group kill path is untested).
