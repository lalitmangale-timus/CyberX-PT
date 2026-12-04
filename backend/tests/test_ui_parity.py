"""Phase 1: demo-mode UI parity with the approved mockup, and zero network requests in demo mode.

Renders references/WebSentinel_V3_External_Tools.html and frontend/index.html (file://, demo mode)
side by side in a real browser and compares screenshots page by page.
Requires Playwright plus a local Edge or Chrome; skipped otherwise.
"""
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
REF = (ROOT / "references" / "WebSentinel_V3_External_Tools.html").as_uri()
APP = (ROOT / "frontend" / "index.html").as_uri()
SHOTS = ROOT / "docs" / "screenshots"
PAGES = ["Dashboard", "Scan", "External Tools", "Findings", "Reports"]

playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as p:
        b = None
        for channel in ("msedge", "chrome", None):
            try:
                b = p.chromium.launch(channel=channel) if channel else p.chromium.launch()
                break
            except Exception:  # browser channel not installed
                continue
        if b is None:
            pytest.skip("No Chromium-based browser available")
        yield b
        b.close()


def _open(browser, url, width, height, theme):
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    external = []
    page.on("request", lambda r: external.append(r.url) if not r.url.startswith(("file:", "data:")) else None)
    page.goto(url)
    if theme == "dark":
        page.click("#theme")
    return ctx, page, external


# Approved deviation from the mockup: the "External security tools" card is removed from the Scan page.
DROP_TOOL_CARD = """() => { for (const h of document.querySelectorAll('main .card h2'))
  if (h.textContent === 'External security tools') h.closest('.card').remove(); }"""


# Approved V4 addition: one "AI Intelligence" nav entry. It is hidden only for the pixel comparison so the
# five original pages are still compared pixel-for-pixel against the mockup.
HIDE_AI_NAV = """() => { for (const b of document.querySelectorAll('aside .nav'))
  if (b.textContent.trim() === 'AI Intelligence') b.style.display = 'none'; }"""


def _nav(page, name):
    page.locator("aside .nav", has_text=name).first.click()
    page.wait_for_timeout(120)


@pytest.mark.parametrize("width,height", [(1366, 900), (390, 844)])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_demo_pages_match_reference(browser, width, height, theme):
    from PIL import Image, ImageChops  # noqa: F401  (optional, only for diff stats)

    SHOTS.mkdir(parents=True, exist_ok=True)
    rctx, ref, _ = _open(browser, REF, width, height, theme)
    actx, app, external = _open(browser, APP, width, height, theme)
    try:
        for name in PAGES:
            _nav(ref, name)
            _nav(app, name)
            tag = f"{name.replace(' ', '_')}_{theme}_{width}"
            ref.evaluate(DROP_TOOL_CARD)
            app.evaluate(HIDE_AI_NAV)
            a = ref.screenshot(full_page=True)
            b = app.screenshot(full_page=True)
            (SHOTS / f"ref_{tag}.png").write_bytes(a)
            (SHOTS / f"app_{tag}.png").write_bytes(b)
            assert a == b or _pixel_diff(a, b) == 0, f"Visual difference on {tag}"
        app.evaluate("() => render()")  # rebuild the nav without the comparison-only hiding
        assert app.locator("aside .nav").count() == 6
        _nav(app, "AI Intelligence")
        assert "Demo mode sends no requests and shows no AI results" in app.locator("main").inner_text()
        assert external == [], f"Demo mode made network requests: {external}"
    finally:
        rctx.close()
        actx.close()


def test_demo_scan_flow_offline(browser):
    """Run the demo simulation end to end in both files and compare the finished state."""
    shots = []
    for url in (REF, APP):
        ctx, page, external = _open(browser, url, 1366, 900, "light")
        _nav(page, "Scan")
        page.fill("#target", "https://example.com")
        page.select_option("#mode", "Quick")
        page.check("#auth")
        page.locator("button.primary", has_text="Start demo scan").click()
        page.wait_for_selector("text=Assessment complete", timeout=15000)
        page.wait_for_timeout(600)  # let the progress-bar transition settle
        page.evaluate(DROP_TOOL_CARD)
        page.evaluate(HIDE_AI_NAV)
        shots.append(page.screenshot(full_page=True, animations="disabled"))
        _nav(page, "Findings")
        assert page.locator("tbody tr").count() == 4
        page.locator("button", has_text="Details").first.click()
        assert page.locator("dialog#detail[open]").count() == 1
        assert external == []
        ctx.close()
    assert shots[0] == shots[1] or _pixel_diff(*shots) == 0


def _pixel_diff(a: bytes, b: bytes) -> int:
    import io

    from PIL import Image, ImageChops

    ia, ib = Image.open(io.BytesIO(a)).convert("RGB"), Image.open(io.BytesIO(b)).convert("RGB")
    if ia.size != ib.size:
        return -1
    bbox = ImageChops.difference(ia, ib).getbbox()
    return 0 if bbox is None else (bbox[2] - bbox[0]) * (bbox[3] - bbox[1])
