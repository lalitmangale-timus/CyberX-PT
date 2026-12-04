"""REST + SSE API. All responses are JSON except the CSV export and the event stream.
Errors: {"error": {"code": str, "message": str}}."""
from __future__ import annotations

import asyncio
import json
import re
from typing import Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from ..assessments.service import TERMINAL, ApiError, AssessmentService
from ..reports.csv_export import build_csv
from ..tool_registry.registry import TOOL_NAMES, ToolRegistry

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


class CreateAssessment(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    depth: Literal["Quick", "Standard", "Deep"] = "Standard"
    authorization_confirmed: bool
    authorization_note: str | None = Field(default=None, max_length=500)


class ToolPreferences(BaseModel):
    enabled: dict[str, bool]


def build_router(svc: AssessmentService, registry: ToolRegistry, ai=None) -> APIRouter:
    r = APIRouter(prefix="/api")

    @r.get("/health")
    def health():
        return {"status": "ok", "version": "3.0.0", "mock_tools": svc.settings.mock_tools}

    @r.get("/assessments")
    def list_assessments(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)):
        return svc.list(limit, offset)

    @r.post("/assessments", status_code=201)
    def create(body: CreateAssessment, request: Request):
        return svc.create(body.target, body.depth, body.authorization_confirmed, body.authorization_note,
                          request.client.host if request.client else "unknown")

    @r.get("/assessments/{aid}")
    def get(aid: str):
        return svc.get(aid)

    @r.post("/assessments/{aid}/{action}")
    def control(aid: str, action: Literal["pause", "resume", "cancel"]):
        return svc.control(aid, action)

    @r.get("/assessments/{aid}/events")
    def events(aid: str, after: int = Query(0, ge=0), limit: int = Query(500, ge=1, le=2000)):
        return {"items": svc.events(aid, after, limit)}

    @r.get("/assessments/{aid}/stream")
    async def stream(aid: str, request: Request, after: int = Query(0, ge=0)):
        svc.get(aid)  # 404 early

        async def gen():
            last, idle = after, 0
            while True:
                if await request.is_disconnected():
                    return
                evs = await asyncio.to_thread(svc.events, aid, last, 200)
                for e in evs:
                    last = e["seq"]
                    yield f"id: {e['seq']}\ndata: {json.dumps(e)}\n\n"
                if not evs:
                    status = (await asyncio.to_thread(svc.get, aid))["status"]
                    if status in TERMINAL and aid not in svc.jobs:
                        yield "event: end\ndata: {}\n\n"
                        return
                    idle += 1
                    if idle % 30 == 0:
                        yield ": keep-alive\n\n"
                await asyncio.sleep(0.4)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @r.get("/assessments/{aid}/findings")
    def findings(aid: str, severity: str | None = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        if severity and severity not in SEVERITIES:
            raise ApiError(400, "invalid_severity", "Unknown severity.")
        return svc.findings(aid, severity, limit, offset)

    @r.get("/assessments/{aid}/findings/{fid}")
    def finding(aid: str, fid: str):
        if not re.fullmatch(r"F-[0-9a-f]{10}", fid):
            raise ApiError(404, "not_found", "Finding not found.")
        return svc.finding(aid, fid)

    @r.get("/assessments/{aid}/coverage")
    def coverage(aid: str):
        return svc.coverage(aid)

    @r.get("/assessments/{aid}/report.csv")
    def report_csv(aid: str, ai_run: str | None = Query(None, max_length=64)):
        a = svc.get(aid)
        if a["status"] not in TERMINAL:
            raise ApiError(409, "not_finished", "The report is available when the assessment finishes.")
        items = svc.findings(aid, None, 500, 0)["items"]
        summary = None
        if ai_run and ai is not None:
            summary = ai.run(ai_run)
            if summary["assessment_id"] != aid or summary["feature"] != "report_summary" or summary["status"] != "completed":
                raise ApiError(400, "bad_ai_run", "That AI summary does not belong to this assessment's report.")
        body = build_csv(a, items, svc.coverage(aid), summary)
        return Response("﻿" + body, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="CyberX-PT-{aid}.csv"'})

    @r.get("/tools")
    def tools(refresh: bool = False):
        registry.refresh(force=refresh)
        items, checked = registry.inventory()
        return {"tools": items, "checked_at": checked}

    @r.put("/tools/preferences")
    def set_prefs(body: ToolPreferences):
        if svc.db.one("SELECT 1 FROM assessments WHERE status IN ('queued','running','paused')"):
            raise ApiError(409, "assessment_active", "Tool configuration is frozen while an assessment is active.")
        bad = [k for k in body.enabled if k not in TOOL_NAMES]
        if bad:
            raise ApiError(400, "unknown_tool", f"Unknown tool: {', '.join(bad)[:100]}")
        registry.set_preferences(body.enabled)
        svc.db.audit("tool_preferences", None, body.enabled)
        items, checked = registry.inventory()
        return {"tools": items, "checked_at": checked}

    @r.post("/tools/preferences/reset")
    def reset_prefs():
        if svc.db.one("SELECT 1 FROM assessments WHERE status IN ('queued','running','paused')"):
            raise ApiError(409, "assessment_active", "Tool configuration is frozen while an assessment is active.")
        registry.reset_preferences()
        svc.db.audit("tool_preferences_reset")
        items, checked = registry.inventory()
        return {"tools": items, "checked_at": checked}

    return r
