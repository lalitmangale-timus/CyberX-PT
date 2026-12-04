"""Advisory AI API (/api/ai/*). Read-only with respect to assessment data; separate from scan control."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from ..ai import analysis
from ..ai.evidence import project_of
from ..ai.service import AIService
from ..assessments.service import ApiError


class ConfigPatch(BaseModel, extra="forbid"):
    enabled: bool | None = None
    provider: str | None = Field(default=None, max_length=40)
    models: dict[str, str] | None = None
    base_urls: dict[str, str] | None = None
    timeout_s: int | None = None
    max_retries: int | None = None
    max_output_tokens: int | None = None
    allow_rule_based: bool | None = None
    cloud_enabled: bool | None = None
    features: dict[str, bool] | None = None


class TestBody(BaseModel):
    provider: str = Field(max_length=40)
    model: str = Field(min_length=1, max_length=200)


class ConsentBody(BaseModel):
    provider: str = Field(max_length=40)
    grant: bool
    disclosure_version: str | None = Field(default=None, max_length=10)


class RunBody(BaseModel):
    assessment_id: str = Field(max_length=64)
    feature: str = Field(max_length=40)
    finding_id: str | None = Field(default=None, max_length=64)
    question: str | None = Field(default=None, max_length=500)
    mode: Literal["llm", "rule_based"] = "llm"
    force: bool = False


class ReviewBody(BaseModel):
    decision: Literal["accepted", "rejected", "needs_follow_up"]
    note: str | None = Field(default=None, max_length=1000)


class EditBody(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


def build_ai_router(ai: AIService) -> APIRouter:
    r = APIRouter(prefix="/api/ai")

    def _a(aid: str):
        a = ai.db.one("SELECT * FROM assessments WHERE id=?", (aid,))
        if not a:
            raise ApiError(404, "not_found", "Assessment not found.")
        return a

    @r.get("/status")
    def status(refresh: bool = False):
        return ai.status(refresh)

    @r.get("/config")
    def config():
        return ai.public_config()

    @r.put("/config")
    def put_config(body: ConfigPatch):
        return ai.update_config(body.model_dump(exclude_none=True))

    @r.get("/providers/{name}/models")
    def models(name: str):
        return ai.models(name)

    @r.post("/test")
    def test(body: TestBody):
        return ai.test_connection(body.provider, body.model)

    @r.get("/assessments/{aid}/consent")
    def consent(aid: str):
        return ai.consent(aid)

    @r.post("/assessments/{aid}/consent")
    def set_consent(aid: str, body: ConsentBody):
        return ai.set_consent(aid, body.provider, body.grant, body.disclosure_version)

    @r.get("/assessments/{aid}/coverage")
    def coverage(aid: str):
        _a(aid)
        return analysis.coverage_stats(ai.db, aid)

    @r.get("/assessments/{aid}/risk")
    def risk(aid: str):
        _a(aid)
        return {**analysis.risk_ranking(ai.db, aid), "ml": analysis.ml_status(analysis.ml_dir())}

    @r.get("/assessments/{aid}/history")
    def history(aid: str):
        return analysis.history(ai.db, aid, project_of(_a(aid)))

    @r.get("/ml")
    def ml():
        return analysis.ml_status(analysis.ml_dir())

    @r.post("/runs", status_code=202)
    def create_run(body: RunBody):
        return ai.create_run(body.assessment_id, body.feature, body.finding_id, body.question, body.mode, body.force)

    @r.get("/runs")
    def runs(assessment_id: str | None = None, finding_id: str | None = None, feature: str | None = None,
             limit: int = Query(20, ge=1, le=100)):
        return ai.runs(assessment_id, finding_id, feature, limit)

    @r.get("/runs/{rid}")
    def run(rid: str):
        return ai.run(rid)

    @r.post("/runs/{rid}/cancel")
    def cancel(rid: str):
        return ai.cancel(rid)

    @r.post("/runs/{rid}/review")
    def review(rid: str, body: ReviewBody):
        return ai.review(rid, body.decision, body.note)

    @r.put("/runs/{rid}/summary")
    def edit(rid: str, body: EditBody):
        return ai.edit(rid, body.text)

    return r
