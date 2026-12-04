"""Opt-in: run the REAL installed tool adapters (FFUF, Nuclei, SearchSploit, Nmap if present) against the local
lab fixture only. Enable with WS_RUN_REAL_TOOLS=1. Each tool's outcome is asserted from its real output;
tools that are not installed must be reported as 'not_installed', never as completed."""
import os
import time

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import H, make_settings

pytestmark = pytest.mark.skipif(os.environ.get("WS_RUN_REAL_TOOLS") != "1", reason="set WS_RUN_REAL_TOOLS=1 to run real tools")


def test_real_tools_against_lab(tmp_path, lab, lab_log):
    app = create_app(make_settings(tmp_path, mock_tools=False))
    app.state.registry.refresh(force=True)
    with TestClient(app) as c:
        inv = {t["name"]: t for t in c.get("/api/tools").json()["tools"]}
        r = c.post("/api/assessments", json={"target": lab, "depth": "Quick", "authorization_confirmed": True}, headers=H)
        aid = r.json()["id"]
        end = time.monotonic() + 900
        while time.monotonic() < end:
            a = c.get(f"/api/assessments/{aid}").json()
            if a["status"] in ("completed", "partial", "failed", "cancelled") and aid not in app.state.svc.jobs:
                break
            time.sleep(1)
        tools = {t["name"]: t for t in a["tools"]}
        print("\nTOOL RESULTS:", {k: (v["status"], v["detail"]) for k, v in tools.items()})
        print("STATUS:", a["status"], a["error"], "requests:", a["requests_made"], "fixture hits:", len(lab_log))
        for name, t in tools.items():
            if inv[name]["enabled"] and inv[name]["installed"] is False:
                assert t["status"] == "not_installed", (name, t)
        items = c.get(f"/api/assessments/{aid}/findings?limit=500").json()["items"]
        for f in items:
            assert "mock" not in f["source"].lower() and not f["observation"].startswith("[Mock")
        if tools["FFUF"]["status"] == "completed":
            ffuf_hits = [p for _, p, h in lab_log if "content discovery" in h.get("User-Agent", "")]
            assert ffuf_hits, "FFUF reported completed but sent no requests"
            assert any(f["check_id"] == "content.sensitive_files" and f["location"] == "/.git/HEAD" for f in items)
        print("METHODS SEEN BY TARGET:", sorted({m for m, _, _ in lab_log}))
        assert {m for m, _, _ in lab_log} <= {"GET", "HEAD"}, [(m, p) for m, p, _ in lab_log if m not in ("GET", "HEAD")][:20]
        print("FINDINGS:", sorted({(f["source"], f["title"]) for f in items}))
