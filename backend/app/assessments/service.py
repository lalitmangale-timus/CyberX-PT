"""Assessment lifecycle: creation (authorization + scope), explicit state transitions, queries.

States: queued → running ⇄ paused → completed | partial | cancelled | failed.
The `assessments.status` column is the single source of truth.
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

from ..config import DEPTH_LIMITS, Settings
from ..db import Database, now
from ..security.scope import Scope, ScopeError, ScopePolicy, normalize_target
from ..tool_registry.registry import ToolRegistry
from .job import Job
from .owasp import OWASP_VERSION, owasp_rollup
from .worker import Worker

ACTIVE = ("queued", "running", "paused")
TERMINAL = ("completed", "partial", "cancelled", "failed")
TRANSITIONS = {"pause": ("running",), "resume": ("paused", "running"), "cancel": ACTIVE}
TOOL_LABELS = {"queued": "Queued", "running": "Running", "completed": "Completed", "failed": "Failed", "cancelled": "Cancelled",
               "skipped": "Skipped", "disabled": "Disabled", "not_installed": "Not installed", "not_applicable": "Source required",
               "analyst_only": "Analyst only", "environment_only": "Environment only"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class AssessmentService:
    def __init__(self, db: Database, settings: Settings, registry: ToolRegistry, policy: ScopePolicy, transport=None):
        self.db, self.settings, self.registry, self.policy, self.transport = db, settings, registry, policy, transport
        self.jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def recover(self) -> None:
        """Assessments left active by a previous process cannot be resumed: mark failed, keep partial results."""
        for r in self.db.q("SELECT id FROM assessments WHERE status IN ('queued','running','paused')"):
            self.db.x("UPDATE assessments SET status='failed', error=?, finished_at=? WHERE id=?",
                      ("Interrupted by a server restart; partial results retained.", now(), r["id"]))
            self.db.x("UPDATE tool_runs SET status='skipped', detail='Interrupted by server restart' WHERE assessment_id=? AND status IN ('queued','running')", (r["id"],))
            self.db.audit("recover_interrupted", r["id"])

    # ------------------------------------------------------------ create
    def create(self, target_input: str, depth: str, authorized: bool, note: str | None, client_ip: str) -> dict:
        if depth not in DEPTH_LIMITS:
            raise ApiError(400, "invalid_depth", "Scan depth must be Quick, Standard or Deep.")
        if authorized is not True:
            raise ApiError(403, "authorization_required", "Confirm that you have permission to assess this target.")
        try:
            target = normalize_target(target_input)
            if self.transport is not None:  # unit tests with an in-process transport
                ips = ["203.0.113.10"]
            elif target.is_ip:
                self.policy.check_host_name(target.host)
                self.policy.check_ip(target.host, target.port)
                ips = [target.host]
            else:
                ips = self.policy.resolve(target.host, target.port)
        except ScopeError as e:
            self.db.audit("create_rejected", None, {"code": e.code, "target": target_input[:200], "client": client_ip})
            raise ApiError(400 if e.code in ("invalid_target", "unsupported_protocol", "credentials_in_url", "dns_failure") else 403, e.code, str(e))
        scope = Scope.for_target(target, ips)
        with self._lock:
            if self.db.one("SELECT 1 FROM assessments WHERE status IN ('queued','running','paused')"):
                raise ApiError(409, "assessment_active", "Another assessment is active. Stop it or wait for it to finish.")
            self.registry.refresh()
            tools, _ = self.registry.inventory()
            aid = uuid.uuid4().hex[:16]
            confirmed = datetime.now(timezone.utc)
            auth = {"statement": "I have permission to assess this target", "confirmed": True, "note": (note or "")[:500],
                    "confirmed_at": confirmed.isoformat(timespec="seconds"), "client": client_ip,
                    "expires_at": (confirmed + timedelta(hours=self.settings.authorization_hours)).isoformat(timespec="seconds")}
            snapshot = [{k: t[k] for k in ("name", "enabled", "installed", "version", "detail", "eligible", "role")} | {"path": self._path(t["name"])}
                        for t in tools]
            limits = DEPTH_LIMITS[depth]
            self.db.x(
                "INSERT INTO assessments(id, target_input, target_url, scheme, host, port, scope_json, depth, status, auth_json, "
                "tools_json, limits_json, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (aid, target_input.strip()[:2048], target.url, target.scheme, target.host, target.port, json.dumps(scope.to_dict()),
                 depth, "queued", json.dumps(auth), json.dumps(snapshot), json.dumps(limits), now()))
            self.db.audit("create", aid, {"target": target.url, "depth": depth, "client": client_ip})
            job = Job(self.db, aid)
            job.event("created", f"Target registered: {target.origin} ({depth})")
            self.jobs[aid] = job
            Worker(self.db, job, target, scope, self.policy, limits, snapshot, self.settings.mock_tools,
                   on_done=self._done, transport=self.transport).start()
        return self.get(aid)

    def _path(self, name: str) -> str | None:
        r = self.db.one("SELECT path FROM tool_status WHERE tool=?", (name,))
        return r["path"] if r else None

    def _done(self, aid: str) -> None:
        self.jobs.pop(aid, None)
        self.db.audit("finished", aid, {"status": self.db.one("SELECT status FROM assessments WHERE id=?", (aid,))["status"]})

    # ------------------------------------------------------------ control
    def control(self, aid: str, action: str) -> dict:
        row = self._row(aid)
        if row["status"] not in TRANSITIONS[action]:
            raise ApiError(409, "invalid_transition", f"Cannot {action} an assessment that is {row['status']}.")
        job = self.jobs.get(aid)
        if job is None:
            raise ApiError(409, "no_worker", "This assessment has no running worker.")
        if action == "pause":
            job.request_pause()
            self.db.x("UPDATE assessments SET pause_requested=1 WHERE id=?", (aid,))
            job.event("control", "Pause requested; takes effect after the current request or tool run")
        elif action == "resume":
            job.request_resume()
            self.db.x("UPDATE assessments SET pause_requested=0 WHERE id=?", (aid,))
        else:
            job.request_cancel()
            self.db.x("UPDATE assessments SET cancel_requested=1 WHERE id=?", (aid,))
            job.event("control", "Stop requested; finishing safely")
        self.db.audit(action, aid)
        return self.get(aid)

    def wait(self, aid: str, timeout: float = 60) -> dict:
        """Test helper: block until the worker has finished."""
        import time
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self._row(aid)["status"] in TERMINAL and aid not in self.jobs:
                break
            time.sleep(0.1)
        return self.get(aid)

    # ------------------------------------------------------------ queries
    def _row(self, aid: str):
        if not isinstance(aid, str) or not aid.isalnum() or len(aid) > 32:
            raise ApiError(404, "not_found", "Assessment not found.")
        row = self.db.one("SELECT * FROM assessments WHERE id=?", (aid,))
        if not row:
            raise ApiError(404, "not_found", "Assessment not found.")
        return row

    def serialize(self, row, with_map: bool = True) -> dict:
        aid = row["id"]
        sev = {r["severity"]: r["c"] for r in self.db.q("SELECT severity, COUNT(*) c FROM findings WHERE assessment_id=? GROUP BY severity", (aid,))}
        pages = self.db.one("SELECT COUNT(*) c FROM nodes WHERE assessment_id=?", (aid,))["c"]
        endpoints = self.db.one("SELECT COUNT(*) c FROM nodes WHERE assessment_id=? AND depth>0 AND (source='ffuf' OR content_type LIKE '%json%' "
                                "OR content_type LIKE '%xml%' OR url LIKE '%/api%')", (aid,))["c"]
        runs = {r["tool"]: r for r in self.db.q("SELECT * FROM tool_runs WHERE assessment_id=?", (aid,))}
        snapshot = json.loads(row["tools_json"])
        tools = []
        for t in snapshot:
            r = runs.get(t["name"])
            st = r["status"] if r else "queued"
            tools.append({"name": t["name"], "enabled": t["enabled"], "status": st, "label": TOOL_LABELS.get(st, st),
                          "detail": r["detail"] if r else "Waiting for its stage"})
        out = {
            "id": aid, "target": row["target_url"], "target_input": row["target_input"], "depth": row["depth"],
            "status": row["status"], "stage_index": row["stage_index"], "progress": row["progress"],
            "pause_requested": bool(row["pause_requested"]), "cancel_requested": bool(row["cancel_requested"]),
            "pause_supported": True, "pause_note": "Pause takes effect between requests; a running external tool finishes first.",
            "scope": json.loads(row["scope_json"]), "authorization": json.loads(row["auth_json"]),
            "limits": json.loads(row["limits_json"]), "tools": tools,
            "created_at": row["created_at"], "started_at": row["started_at"], "finished_at": row["finished_at"],
            "error": row["error"], "requests_made": row["requests_made"],
            "counts": {"pages": pages, "endpoints": endpoints, "findings": sum(sev.values()), "by_severity": sev},
        }
        if with_map:
            nodes = self.db.q("SELECT id, url, label, parent_id, depth, status_code, content_type, source FROM nodes WHERE assessment_id=? ORDER BY depth, id LIMIT 60", (aid,))
            out["map"] = {"total": pages, "nodes": [dict(n) for n in nodes]}
        return out

    def get(self, aid: str) -> dict:
        return self.serialize(self._row(aid))

    def list(self, limit: int, offset: int) -> dict:
        total = self.db.one("SELECT COUNT(*) c FROM assessments")["c"]
        rows = self.db.q("SELECT * FROM assessments ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?", (limit, offset))
        return {"items": [self.serialize(r, with_map=False) for r in rows], "total": total, "limit": limit, "offset": offset}

    def events(self, aid: str, after: int, limit: int) -> list[dict]:
        self._row(aid)
        return [{"seq": r["seq"], "ts": r["ts"], "kind": r["kind"], "message": r["message"], "data": json.loads(r["data_json"] or "{}")}
                for r in self.db.q("SELECT * FROM events WHERE assessment_id=? AND seq>? ORDER BY seq LIMIT ?", (aid, after, limit))]

    def findings(self, aid: str, severity: str | None, limit: int, offset: int) -> dict:
        self._row(aid)
        order = "CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, created_at"
        where, args = "assessment_id=?", [aid]
        if severity:
            where += " AND severity=?"
            args.append(severity)
        total = self.db.one(f"SELECT COUNT(*) c FROM findings WHERE {where}", tuple(args))["c"]
        rows = self.db.q(f"SELECT * FROM findings WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?", (*args, limit, offset))
        items = []
        for r in rows:
            d = self._finding(r)
            d["evidence_ids"] = [e["id"] for e in self.db.q("SELECT id FROM evidence WHERE finding_id=? ORDER BY created_at", (r["id"],))]
            items.append(d)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def _finding(r) -> dict:
        return {k: r[k] for k in ("id", "assessment_id", "check_id", "title", "category", "owasp", "severity", "confidence", "status",
                                  "source", "location", "observation", "remediation", "cwe", "created_at")}

    def finding(self, aid: str, fid: str) -> dict:
        self._row(aid)
        r = self.db.one("SELECT * FROM findings WHERE id=? AND assessment_id=?", (fid, aid))
        if not r:
            raise ApiError(404, "not_found", "Finding not found.")
        d = self._finding(r)
        d["evidence"] = [dict(e) for e in self.db.q("SELECT id, method, url, status_code, excerpt, created_at FROM evidence WHERE finding_id=? ORDER BY created_at", (fid,))]
        return d

    def coverage(self, aid: str) -> dict:
        row = self._row(aid)
        rows = [dict(r) for r in self.db.q("SELECT check_id, name, owasp, method, result, detail FROM coverage WHERE assessment_id=? ORDER BY owasp, check_id", (aid,))]
        report = json.loads(row["report_json"] or "{}")
        return {"owasp_version": OWASP_VERSION, "checks": rows, "owasp": owasp_rollup(rows),
                "limitations": report.get("limitations", []), "technologies": report.get("technologies", []),
                "requests_made": row["requests_made"]}
