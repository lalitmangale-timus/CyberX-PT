"""V4 AI Intelligence UI in a real browser against the real server, with a MOCKED model provider (no real model)."""
import socket
import threading
import time

import httpx
import pytest

from tests.conftest import H, make_settings
from tests.test_ai import Mock
from tests.test_ui_live import browser  # noqa: F401  (fixture)
from tests.test_ui_parity import _nav

pytest.importorskip("playwright.sync_api")


@pytest.fixture
def ai_server(tmp_path, lab):
    import uvicorn

    from app.main import create_app

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    st = make_settings(tmp_path)
    st.port = port
    app = create_app(st, ai_providers={"ollama": Mock("ollama")})
    app.state.registry.refresh(force=True)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    aid = httpx.post(base + "/api/assessments", json={"target": lab, "depth": "Quick", "authorization_confirmed": True}, headers=H).json()["id"]
    app.state.svc.wait(aid, 120)
    while aid in app.state.svc.jobs:
        time.sleep(0.1)
    httpx.put(base + "/api/ai/config", json={"models": {"ollama": "mock-model"}}, headers=H)
    Mock.behaviour, Mock.model_list = "ok", ["mock-model"]
    yield base, app
    srv.should_exit = True
    t.join(5)


def test_ai_intelligence_page_and_contextual_actions(browser, ai_server):  # noqa: F811
    base, app = ai_server
    ctx = browser.new_context(viewport={"width": 1366, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(base + "/?mode=live")
    assert page.locator("aside .nav").count() == 6
    page.wait_for_selector("text=Open AI Intelligence")
    page.wait_for_selector("main >> text=LLM active")  # compact dashboard indicator

    # AI Intelligence page: real status, honest GPU/offload, ML unavailable, deterministic review data
    _nav(page, "AI Intelligence")
    page.wait_for_selector("text=AI provider")
    main = page.locator("main")
    text = main.inner_text()
    for s in ("LLM active", "Model offload", "unknown", "Risk prioritisation", "Recent AI jobs",
              "Read-only assistant", "Cloud providers", "Last successful AI run: none yet"):
        assert s in text, s
    assert page.locator("details:has-text('Advanced settings')").get_attribute("open") is None  # collapsed
    page.locator("button", has_text="Test connection").click()
    page.wait_for_selector("text=Connection OK")
    assert "Synthetic test data only" in main.inner_text()
    page.locator("button", has_text="Coverage analysis").click()
    page.wait_for_selector("main >> text=Facts from evidence")
    assert "AI (LLM) · ollama · mock-model" in main.inner_text() and "111 in / 22 out tokens" in main.inner_text()
    page.locator("main button", has_text="Accepted").first.click()
    page.wait_for_selector("text=Human review: Accepted")

    # Scan page: post-assessment review with deterministic denominators, scan controls unchanged
    _nav(page, "Scan")
    page.wait_for_selector("text=Post-assessment review")
    assert "applicable checks ran" in main.inner_text() and "of 10 OWASP categories" in main.inner_text()

    # Findings: AI Review / Suggested Fix in the details modal; finding itself unchanged
    _nav(page, "Findings")
    page.locator("button", has_text="Details").first.click()
    dlg = page.locator("dialog#detail")
    dlg.locator("button", has_text="AI Review").click()
    dlg.locator("text=Evidence inconclusive · advisory").wait_for()
    dlg.locator("button", has_text="Suggested Fix").click()
    dlg.locator("text=Suggested fix").first.wait_for()
    dlg.locator("summary", has_text="Evidence refs").first.click()
    assert "Human review: not reviewed yet" in dlg.inner_text()
    dlg.locator("button[aria-label=Close]").click()

    # Reports: optional, attributed, editable AI summary, included in CSV only when chosen
    _nav(page, "Reports")
    page.locator("button", has_text="Generate AI summary").click()
    page.wait_for_selector("#aiSum")
    page.fill("#aiSum", "Analyst-edited executive summary.")
    page.locator("button", has_text="Save edit").click()
    page.wait_for_selector("text=Edited by a human")
    page.locator("label:has-text('Include in CSV') input").check()
    with page.expect_download() as dl:
        page.locator("button", has_text="Download CSV").click()
    csv = open(dl.value.path(), encoding="utf-8-sig").read()
    assert "AI summary (advisory)" in csv and "Analyst-edited executive summary." in csv

    # Dark theme + mobile width: no horizontal scroll on the AI page
    page.locator("#theme").click()
    page.set_viewport_size({"width": 390, "height": 844})
    _nav(page, "AI Intelligence")
    page.wait_for_selector("text=AI provider")
    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1")
    assert errors == [], errors
    ctx.close()
