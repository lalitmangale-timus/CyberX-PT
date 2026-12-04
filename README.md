# CyberX PT

Independent web application security assessment tool for **explicitly authorized** websites, web applications and APIs.
The UI is the approved V3 mockup (`references/WebSentinel_V3_External_Tools.html`); HEAVEN served only as a functional reference.

* **Demo mode**: the original mockup simulation. It makes no network requests and creates no evidence. It works from `file://`.
* **Live mode**: the same five pages, driven by a local FastAPI backend. It runs bounded, non-destructive checks against an authorized target and shows real progress events, findings with evidence, coverage, and CSV/print reports.

Click the **Demo mode / Live mode** tag in the header to switch modes. The server starts in live mode, and `file://` is always demo.

## Requirements

* Python 3.11+ (tested with 3.12.10 on Windows 11)
* Optional external tools, detected at runtime and never installed automatically. See [docs/TOOLS.md](docs/TOOLS.md).
* Optional: Edge or Chrome for the UI tests (Playwright uses the installed browser channel).

## Setup and start (Windows PowerShell)

```powershell
cd WebSentinel
python -m venv .venv
.\.venv\Scripts\python -m pip install -r backend\requirements-dev.txt
cd backend
..\.venv\Scripts\python -m app.main          # http://127.0.0.1:8765
```

macOS/Linux: use `.venv/bin/python` instead.

Configuration is read from environment variables. See [.env.example](.env.example).

### Assessing a local lab target

Private, loopback and reserved addresses are rejected unless you list them in a separate lab policy:

```powershell
$env:WS_LAB_NETWORKS = "127.0.0.1/32"
# terminal 1: the bundled deliberately-misconfigured lab app
cd backend; ..\.venv\Scripts\python -m tests.fixtures.lab_server 8081
# terminal 2
cd backend; $env:WS_LAB_NETWORKS="127.0.0.1/32"; ..\.venv\Scripts\python -m app.main
```

Then open http://127.0.0.1:8765, go to **Scan**, enter `http://127.0.0.1:8081/`, tick the authorization box and press **Start assessment**.
For DVWA, see [docs/TOOLS.md](docs/TOOLS.md#docker--dvwa-lab).

### Docker (local only)

```powershell
docker compose up --build      # published on 127.0.0.1:8765 only
```

The image does not include the external tools; they show as "Not installed".

## Advisory AI (V4, optional)

The **AI Intelligence** page adds advisory review of *finished* assessments: evidence review, suggested fixes, coverage analysis, an attack-surface summary, an editable report summary and a read-only assistant. It also shows rule-based risk prioritisation and history.
AI never runs tools, contacts targets, or changes findings or severities. Every result needs human review.

* **Local (default)**: install [Ollama](https://ollama.com), pull a model yourself (for example `ollama pull qwen3.5:9b`), then select it on the AI Intelligence page and click *Test connection*.
* **Cloud (optional, off by default)**:
  1. Set the provider key on the server (`WS_OPENAI_API_KEY`, `WS_ANTHROPIC_API_KEY`, ...).
  2. For Anthropic, also run `pip install -r backend/requirements-ai-cloud.txt`.
  3. Turn on cloud providers.
  4. Grant per-project consent after reading the data disclosure.
* HEAVEN ML models are not bundled and are shown as unavailable.

Details: [docs/AI_INTEGRATION_STATUS.md](docs/AI_INTEGRATION_STATUS.md).

## Tests

```powershell
cd backend
..\.venv\Scripts\python -m pytest tests -q                          # unit, integration, UI parity, live UI
$env:WS_RUN_REAL_TOOLS="1"; ..\.venv\Scripts\python -m pytest tests\test_real_tools.py -s   # real installed tools vs lab fixture
$env:WS_RUN_REAL_AI="1"; $env:WS_OLLAMA_MODEL="qwen3.5:9b"; ..\.venv\Scripts\python -m pytest tests\test_ai_real.py -s   # real local model, synthetic input
```

All network tests target only the local lab fixture on 127.0.0.1. Results are in [docs/TEST_REPORT.md](docs/TEST_REPORT.md).

## Documentation

* [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md): phases, decisions, blockers, next tasks
* [docs/COVERAGE_AND_LIMITATIONS.md](docs/COVERAGE_AND_LIMITATIONS.md): functional / demo-only / unavailable / planned matrix
* [docs/TOOLS.md](docs/TOOLS.md): the seven external tools: prerequisites, versions, exact invocation and constraints
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): API contract, state machine, scope enforcement, persistence
* [docs/TEST_REPORT.md](docs/TEST_REPORT.md): tests actually executed and their results
* [docs/AI_INTEGRATION_STATUS.md](docs/AI_INTEGRATION_STATUS.md): V4 advisory AI/ML: what exists, safety controls, HEAVEN reuse vs independent work, limitations
