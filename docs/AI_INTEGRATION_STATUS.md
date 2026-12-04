# AI integration status (V4)

Last updated: 2026-12-02. Scope: the advisory AI/ML layer added to the existing CyberX PT application.
Nothing in this layer runs tools, sends requests to targets, or changes findings, severity, confidence, status or CVSS data.

## 1. Audit before V4 (existing / partial / missing)

| Capability | Before V4 | After V4 |
|---|---|---|
| LLM provider gateway (Ollama, OpenAI, Anthropic, Gemini, DeepSeek, local OpenAI-compatible) | Missing | Implemented (`backend/app/ai/providers.py`) |
| Local GPU inference status | Missing | GPU *presence* from `nvidia-smi`; *offload* only as reported by Ollama `/api/ps`, otherwise "unknown" |
| Redaction before model calls | Partial (V3 redaction for storage/export) | V3 rules reused plus model-specific rules (cookies, keys, card/phone numbers, private keys) |
| Evidence review / false-positive review | Missing | Implemented (advisory verdict; finding unchanged) |
| Remediation drafting | Missing (static remediation text only) | Implemented ("Suggested Fix") |
| Coverage analysis | Partial (V3 coverage table + OWASP rollup) | Deterministic denominators + optional AI gap analysis |
| Risk prediction | Missing | Rule-based, transparent prioritisation; HEAVEN ML **unavailable** (no trusted artifacts) |
| AI report summary | Missing | Implemented: optional, attributed, editable, excluded from exports unless included |
| Read-only assistant, recon summary, history correlation | Missing | Implemented (history is deterministic, same project only) |
| Human review of AI output | Missing | Implemented (append-only decisions + edit history) |
| AI job queue separate from scans | Missing | Implemented (queued / running / completed / failed / cancelled, cancel, cache) |

## 2. What was built

* **Data (additive migration v2, `db.py`)**: `ai_config` (non-secret), `ai_consent`, `ai_runs` (feature, status, mode, provider/model, prompt version, evidence revision, input evidence IDs, timestamps, error, tokens, latency, runtime), `ai_results` (structured output, provenance, limitations, edited text), `ai_reviews` (append-only). No existing table was altered. Existing databases upgrade in place (`user_version` 1 → 2).
* **API**: `/api/ai/status|config|providers/{p}/models|test|runs|runs/{id}[/cancel|/review|/summary]|ml` and `/api/ai/assessments/{id}/consent|coverage|risk|history`. `GET /api/assessments/{id}/report.csv?ai_run=<id>` optionally appends a reviewed AI summary; without the parameter the CSV is unchanged.
* **UI**: one new nav page, **AI Intelligence**, in V3 style. Contextual additions: Dashboard (compact AI status card), Scan (post-assessment review card, shown only after an assessment finishes), Findings details (AI Review / Suggested Fix, expandable evidence refs, separate human review), Reports (optional AI summary, editable, include-in-export checkbox). Demo mode shows no AI data and makes no requests.

## 3. Status states

`LLM active` (provider reachable and the selected model is listed) · `ML only` (never reached today: no ML artifacts) · `Rule-based fallback` (LLM unusable, explicit rule-based output allowed) · `Disabled` · `Unavailable`.
"LLM active" means *configured and reachable*. A successful call is shown separately ("Last successful AI run").
Rule-based output only runs when the analyst explicitly requests it. It is labelled "Rule-based (not AI)" and has no provider or model. An LLM failure never silently becomes a rule-based or cloud result.

## 4. Safety controls (implemented and tested)

| Control | Where | Test |
|---|---|---|
| Model has no tools; output is never executed | providers send plain chat requests | `test_all_features_complete_and_scan_data_unchanged`, Anthropic adapter test |
| Read-only: findings/evidence/coverage/tool runs/nodes unchanged | AI service only reads | snapshot equality tests (mocked and real model) |
| Redaction before every model call | `ai/evidence.py` | `test_redaction_and_prompt_injection` |
| Prompt injection: evidence passed as escaped JSON data, declared untrusted | `build_prompt`, `SYSTEM` | same test (injected closing tag cannot break out) |
| Schema validation; invented evidence IDs reject the whole result; facts need refs | `parse_output` | `test_bad_model_output_rejected` (3 cases) |
| Project isolation (project = scheme://host:port) | `create_run`, `history` | `test_cross_project_isolation_and_active_assessment` |
| Post-assessment only; scanning untouched | `create_run` (409 while active) | same test |
| Cloud: admin toggle (default off), per-project consent with versioned disclosure, no silent fallback | `create_run`, consent API | `test_cloud_requires_admin_toggle_and_project_consent`, timeout test |
| Trusted endpoints only (built-in vendor URLs + `WS_AI_TRUSTED_ENDPOINTS`) | `update_config`, `_provider` | `test_untrusted_endpoint_and_key_masking` |
| Keys: environment only, masked, never in DB/browser/logs | `mask_key` | same test (DB dump checked) |
| Connection test sends synthetic data only | `test_connection` | `test_connection_test_uses_synthetic_data` |
| Bounded timeout, retries (0–2), cancellation | service worker | timeout, unavailable and cancel tests |
| Cache by project + assessment + evidence revision + provider/model + prompt version | `create_run` | `test_cache_by_evidence_model_prompt` |
| Raw prompts never returned by the API | `run()` | injection test |
| ML: no fabricated model; pickle/joblib refused; SHA-256 manifest required | `analysis.ml_status` | `test_ml_artifacts_never_unsafely_loaded` |
| Interrupted jobs are marked failed on restart | `AIService.__init__` | `test_restart_marks_unfinished_jobs_failed` |

## 5. HEAVEN reuse vs independent implementation

* **Exact HEAVEN code reuse: none.** The HEAVEN source (`heaven/ai/llm_gateway.py`, `local_llm.py`, `devsecops/ai_remediation.py`) is not available in this workspace; only `references/HEAVEN_WebPT_Optimized.md` is.
* **Taken from HEAVEN's documented design (principles, not code)**: the provider set (Anthropic, OpenAI, Gemini, DeepSeek, local Ollama); AI is advisory and deterministic findings remain the evidence source; no API key needed for core features; redact before model calls; treat target content and tool output as untrusted; no autonomous execution of model output; AI cannot promote a finding to confirmed; secrets outside source control.
* **Independent CyberX PT implementation**: everything in `backend/app/ai/`, the API, the database schema, the UI, the rule-based prioritisation formula, coverage denominators, history correlation and the tests.
* **HEAVEN ML** (ExtraTrees classifier, TF-IDF NVD model): **not available**. No artifacts are installed, and no safe loader exists for its pickle/joblib format. Only an adapter contract is provided (`GET /api/ai/ml`). Nothing simulates it.

## 6. Verified on the development machine (2026-12-02)

* Ollama at 127.0.0.1:11434 with `qwen3.5:9b`. Real smoke test (`docs/real_ai_run.log`) on synthetic lab data:
  * connection test OK;
  * evidence review completed (15.0 s, 607/491 tokens);
  * coverage analysis completed (31.6 s, 4,730/907 tokens).
* Ollama reported the placement as **85% GPU / 15% CPU** (`/api/ps`: 5.45 GB of 6.39 GB in VRAM).
* GPU present: NVIDIA GeForce RTX 5070 Laptop GPU, 8151 MiB, driver 592.82.

## 7. Not verified / limitations

* **Cloud providers were not exercised against real services.** No API keys were used.
  * The OpenAI-compatible, Gemini and DeepSeek adapters follow the vendors' documented request shapes but have only been tested with mocks.
  * The Anthropic adapter uses the official `anthropic` SDK (`messages.create` with `output_config.format` JSON schema, refusal / max_tokens checks, typed exceptions). It was tested against a fake client with the documented shape. The SDK is an optional dependency (`backend/requirements-ai-cloud.txt`) and was not installed during testing.
* Cancellation of a running Ollama generation closes the stream. Cloud calls cannot be interrupted mid-request: the result is discarded and the run is marked cancelled.
* AI output quality is not benchmarked. A real model can produce output that fails validation; that is recorded as `failed`, never as success.
* Redaction is pattern-based and can miss unusual secret formats. Cloud use requires explicit consent for this reason.
* The redaction count shown in provenance is approximate.
