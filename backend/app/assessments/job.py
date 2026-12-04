"""Per-assessment job context: the single writer of assessment state while a worker runs.

Holds the pause/cancel checkpoint and persists events, nodes, findings, evidence, coverage and tool runs.
"""
from __future__ import annotations

import json
import threading
import uuid

from ..db import Database, now
from ..evidence.redact import redact_text, redact_url
from .owasp import CHECKS, category_label


class Cancelled(Exception):
    pass


class Job:
    def __init__(self, db: Database, assessment_id: str):
        self.db, self.id = db, assessment_id
        self.cancel_event = threading.Event()
        self.resume_event = threading.Event()
        self.resume_event.set()
        self.pause_flag = False
        self.limitations: list[str] = []
        self.tech: list[tuple[str, str]] = []
        self._node_ids: dict[str, int] = {}

    # ---------------- control
    def request_pause(self) -> None:
        self.pause_flag = True
        self.resume_event.clear()

    def request_resume(self) -> None:
        self.pause_flag = False
        self.resume_event.set()

    def request_cancel(self) -> None:
        self.cancel_event.set()
        self.resume_event.set()

    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def checkpoint(self) -> None:
        """Called between requests and tool runs. Pausing happens only here (never mid-request)."""
        if self.cancel_event.is_set():
            raise Cancelled()
        if self.pause_flag:
            self.db.x("UPDATE assessments SET status='paused', pause_requested=0 WHERE id=? AND status='running'", (self.id,))
            self.event("control", "Assessment paused")
            while not self.resume_event.wait(0.5):
                pass
            if self.cancel_event.is_set():
                raise Cancelled()
            self.db.x("UPDATE assessments SET status='running' WHERE id=? AND status='paused'", (self.id,))
            self.event("control", "Assessment resumed")

    # ---------------- state
    def event(self, kind: str, message: str, data: dict | None = None) -> None:
        self.db.x("INSERT INTO events(assessment_id, ts, kind, message, data_json) VALUES(?,?,?,?,?)",
                  (self.id, now(), kind, redact_text(message, 500), json.dumps(data or {})))

    def progress(self, stage_index: int, pct: float) -> None:
        self.db.x("UPDATE assessments SET stage_index=?, progress=MAX(progress, ?) WHERE id=?",
                  (stage_index, int(max(0, min(100, pct))), self.id))

    def set_requests(self, n: int) -> None:
        self.db.x("UPDATE assessments SET requests_made=? WHERE id=?", (n, self.id))

    def node(self, url: str, label: str, parent_url: str | None, depth: int, status: int | None,
             content_type: str | None, source: str) -> None:
        url = redact_url(url)
        parent_id = self._node_ids.get(redact_url(parent_url)) if parent_url else None
        nid = self.db.x(
            "INSERT OR IGNORE INTO nodes(assessment_id, url, label, parent_id, depth, status_code, content_type, source) "
            "VALUES(?,?,?,?,?,?,?,?)", (self.id, url, label[:60], parent_id, depth, status, content_type, source))
        if url not in self._node_ids:
            row = self.db.one("SELECT id FROM nodes WHERE assessment_id=? AND url=?", (self.id, url))
            if row:
                self._node_ids[url] = row["id"]

    def finding(self, *, check_id: str, title: str, owasp: str, severity: str, confidence: str, location: str,
                observation: str, remediation: str, source: str = "CyberX PT", cwe: str | None = None,
                status: str = "confirmed", evidence: list[tuple] | None = None, dedupe_key: str | None = None) -> str:
        """Insert or merge (dedupe) a finding. Merging keeps all evidence (capped at 6 items)."""
        key = dedupe_key or f"{check_id}:{location}"
        existing = self.db.one("SELECT id FROM findings WHERE assessment_id=? AND dedupe_key=?", (self.id, key))
        if existing:
            fid = existing["id"]
        else:
            fid = "F-" + uuid.uuid4().hex[:10]
            self.db.x(
                "INSERT INTO findings(id, assessment_id, check_id, dedupe_key, title, category, owasp, severity, confidence, "
                "status, source, location, observation, remediation, cwe, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fid, self.id, check_id, key, redact_text(title, 200), category_label(owasp), owasp, severity, confidence,
                 status, source, redact_text(location, 300), redact_text(observation, 1500), redact_text(remediation, 800), cwe, now()))
            self.event("finding", f"{severity}: {redact_text(title, 120)} ({redact_text(location, 80)})")
        count = self.db.one("SELECT COUNT(*) c FROM evidence WHERE finding_id=?", (fid,))["c"]
        for method, url, status_code, excerpt in (evidence or [])[: max(0, 6 - count)]:
            self.db.x("INSERT INTO evidence(id, finding_id, assessment_id, method, url, status_code, excerpt, created_at) "
                      "VALUES(?,?,?,?,?,?,?,?)",
                      ("EV-" + uuid.uuid4().hex[:10], fid, self.id, method, redact_url(url) if url.startswith("http") else redact_text(url, 200),
                       status_code, redact_text(excerpt or "", 1200), now()))
        return fid

    def cover(self, check_id: str, result: str, detail: str) -> None:
        name, owasp, method = CHECKS[check_id]
        self.db.x("INSERT INTO coverage(assessment_id, check_id, name, owasp, method, result, detail) VALUES(?,?,?,?,?,?,?) "
                  "ON CONFLICT(assessment_id, check_id) DO UPDATE SET result=excluded.result, detail=excluded.detail",
                  (self.id, check_id, name, owasp, method, result, redact_text(detail, 600)))

    def covered(self, check_id: str) -> bool:
        return self.db.one("SELECT 1 FROM coverage WHERE assessment_id=? AND check_id=?", (self.id, check_id)) is not None

    def tool_run(self, tool: str, status: str, detail: str) -> None:
        ts = now()
        self.db.x("INSERT INTO tool_runs(assessment_id, tool, status, detail, started_at, finished_at) VALUES(?,?,?,?,?,?) "
                  "ON CONFLICT(assessment_id, tool) DO UPDATE SET status=excluded.status, detail=excluded.detail, "
                  "started_at=COALESCE(tool_runs.started_at, excluded.started_at), "
                  "finished_at=CASE WHEN excluded.status IN ('completed','failed','cancelled') THEN excluded.finished_at ELSE NULL END",
                  (self.id, tool, status, redact_text(detail, 400), ts if status == "running" else None, ts))
