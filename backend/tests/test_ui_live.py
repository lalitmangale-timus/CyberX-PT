"""Live-mode UI: same layout, driven by the real API + worker events against the local lab fixture (mock tool adapters)."""
import socket
import threading
import time

import pytest

from tests.conftest import make_settings
from tests.test_ui_parity import _nav

playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture
def browser():
    """One browser per test (a shared one trips a Playwright driver crash on context teardown)."""
    with playwright.sync_playwright() as p:
        b = None
        for channel in ("msedge", "chrome", None):
            try:
                b = p.chromium.launch(channel=channel) if channel else p.chromium.launch()
                break
            except Exception:
                continue
        if b is None:
            pytest.skip("No Chromium-based browser available")
        yield b
        b.close()


@pytest.fixture
def server(tmp_path):
    import uvicorn

    from app.main import create_app

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    st = make_settings(tmp_path)
    st.port = port
    app = create_app(st)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


def test_live_mode_end_to_end(browser, server, lab, lab_log):
    ctx = browser.new_context(viewport={"width": 1366, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(server + "/?mode=live")
    assert page.locator("#modeTag").inner_text() == "Live mode"
    # Fresh install: empty states, no demo data
    page.wait_for_selector("text=No assessments yet. Start your first scan.")
    assert [t.inner_text() for t in page.locator(".tile .num").all()] == ["0", "0", "0", "0"]
    _nav(page, "Findings")
    page.wait_for_selector("text=No findings yet")
    _nav(page, "Reports")
    page.wait_for_selector("text=Your report will appear here after an assessment.")
    # External tools: seven rows, detected availability, persisted switch
    _nav(page, "External Tools")
    page.wait_for_selector("text=Availability is detected locally")
    assert page.locator(".engine").count() == 7
    assert page.locator(".engine .small", has_text="Installed · mock").count() == 7
    page.locator(".switch input").nth(5).check(force=True)  # Semgrep on
    page.wait_for_selector("text=7/7 enabled")
    page.locator("button", has_text="Restore defaults").click()
    page.wait_for_selector("text=6/7 enabled")
    # Scan
    _nav(page, "Scan")
    assert page.locator("text=Start demo scan").count() == 0
    page.fill("#target", lab + "/")
    page.select_option("#mode", "Standard")
    page.locator("button.primary", has_text="Start assessment").click()
    page.wait_for_selector("text=Enter a target and confirm authorization.")  # checkbox not ticked → refused
    page.check("#auth")
    page.locator("button.primary", has_text="Start assessment").click()
    page.wait_for_selector("text=Assessment complete", timeout=60000)
    page.wait_for_timeout(500)
    assert page.locator(".stg.done").count() == 5
    log = page.locator("#log").inner_text()
    assert "Target registered" in log and "Report ready" in log and "Discovered /login" in log
    labels = [t.text_content() for t in page.locator(".gmap text").all()]
    assert "127.0.0.1" in labels and "login" in labels
    assert "Login" not in labels and "Pages" not in labels  # no demo nodes in live mode
    assert page.locator("text=External security tools").count() == 0  # tool card removed from Scan (user request)
    page.screenshot(path="../docs/screenshots/live_scan_complete.png", full_page=True, animations="disabled")
    # Findings + details modal with real evidence
    page.locator("button", has_text="View findings").click()
    page.wait_for_selector("text=Missing Content Security Policy")
    opts = page.locator("select[aria-label=Severity] option").all_inner_texts()
    assert opts[0] == "All" and "High" in opts and "Medium" in opts
    rows_all = page.locator("tbody tr").count()
    page.select_option("select[aria-label=Severity]", "High")
    assert 0 < page.locator("tbody tr").count() < rows_all
    page.select_option("select[aria-label=Severity]", "All")
    page.locator("tr", has_text="Cookie security attributes missing").locator("button").click()
    page.wait_for_selector("dialog#detail[open]")
    dlg = page.locator("dialog#detail").inner_text()
    assert "sessionid=<redacted>" in dlg and "s3cr3t" not in dlg and "EV-" in dlg and "Recommended remediation" in dlg
    page.screenshot(path="../docs/screenshots/live_finding_detail.png", animations="disabled")
    page.locator("dialog#detail button", has_text="Close").click()
    # Reports: summary, coverage, CSV download
    _nav(page, "Reports")
    page.wait_for_selector("text=Coverage")
    assert page.locator("text=OWASP Top 10:2025 coverage").count() == 1
    assert page.locator("text=Limitations").count() == 1
    with page.expect_download() as dl:
        page.locator("button", has_text="Download CSV").click()
    content = open(dl.value.path(), encoding="utf-8-sig").read()
    assert "CyberX PT assessment report" in content and "Missing Content Security Policy" in content
    page.screenshot(path="../docs/screenshots/live_report.png", full_page=True, animations="disabled")
    # Dashboard reflects persisted data; theme persists across reload
    _nav(page, "Dashboard")
    page.wait_for_selector("text=View findings →")
    assert page.locator(".tile .num").first.inner_text() == "1"
    page.click("#theme")
    page.reload()
    page.wait_for_selector("text=View findings →")
    assert "dark" in page.evaluate("document.body.className")
    page.screenshot(path="../docs/screenshots/live_dashboard_dark.png", full_page=True, animations="disabled")
    # Mobile width
    page.set_viewport_size({"width": 390, "height": 844})
    _nav(page, "Findings")
    page.wait_for_selector("text=Missing Content Security Policy")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    assert errors == [], errors
    page.close()
    ctx.close()


def test_demo_mode_from_server_makes_no_api_calls(browser, server):
    ctx = browser.new_context()
    page = ctx.new_page()
    calls = []
    page.on("request", lambda r: calls.append(r.url) if "/api/" in r.url else None)
    page.goto(server + "/?mode=demo")
    assert page.locator("#modeTag").inner_text() == "Demo mode"
    _nav(page, "Scan")
    page.fill("#target", "https://example.com")
    page.check("#auth")
    page.select_option("#mode", "Quick")
    page.locator("button.primary", has_text="Start demo scan").click()
    page.wait_for_selector("text=Assessment complete", timeout=15000)
    _nav(page, "External Tools")
    assert page.locator("text=Availability is illustrative").count() == 1
    assert calls == [], calls
    page.close()
    ctx.close()
