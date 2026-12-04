"""Opt-in smoke test against a REAL local Ollama model with SYNTHETIC input only (the local lab fixture).
Enable: WS_RUN_REAL_AI=1 WS_OLLAMA_MODEL=<model> pytest tests/test_ai_real.py -s"""
import os
import time

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import H, make_settings

pytestmark = pytest.mark.skipif(os.environ.get("WS_RUN_REAL_AI") != "1" or not os.environ.get("WS_OLLAMA_MODEL"),
                                reason="set WS_RUN_REAL_AI=1 and WS_OLLAMA_MODEL to run against a local model")


def test_real_local_model_on_lab_evidence(tmp_path, lab):
    app = create_app(make_settings(tmp_path))
    with TestClient(app) as c:
        aid = c.post("/api/assessments", json={"target": lab, "depth": "Quick", "authorization_confirmed": True}, headers=H).json()["id"]
        app.state.svc.wait(aid, 120)
        while aid in app.state.svc.jobs:
            time.sleep(0.1)
        st = c.get("/api/ai/status?refresh=1").json()
        print("\nSTATUS:", st["label"], st["model"], st["health"]["detail"], "| GPU:", st["gpu"]["devices"], "| offload:", st["runtime"])
        assert st["state"] == "llm_active"
        t = c.post("/api/ai/test", json={"provider": "ollama", "model": st["model"]}, headers=H).json()
        print("TEST:", t)
        assert t["ok"] is True and t["input_tokens"] and t["output_tokens"]
        before = [tuple(r) for r in app.state.db.q("SELECT id, severity, confidence, status FROM findings WHERE assessment_id=?", (aid,))]
        fid = before[0][0]
        for feature, finding in (("evidence_review", fid), ("coverage_review", None)):
            rid = c.post("/api/ai/runs", json={"assessment_id": aid, "feature": feature, "finding_id": finding}, headers=H).json()["id"]
            r = app.state.ai.wait(rid, 600)
            print(feature.upper(), r["status"], r["error"], f"{r['latency_ms']} ms", r["input_tokens"], "/", r["output_tokens"], "tokens", r["runtime"])
            if r["result"]:
                print("  ", r["result"]["output"]["summary"][:300])
            # A real model may legitimately produce output that fails validation; that must surface as 'failed', never as success.
            assert r["status"] in ("completed", "failed")
            if r["status"] == "completed":
                assert r["input_tokens"] and r["output_tokens"]
        after = [tuple(r) for r in app.state.db.q("SELECT id, severity, confidence, status FROM findings WHERE assessment_id=?", (aid,))]
        assert before == after
