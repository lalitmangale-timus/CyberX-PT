"""SQLite persistence (local development). Schema is plain SQL so it ports to PostgreSQL;
migrations are versioned with PRAGMA user_version."""
from __future__ import annotations

import json
import pathlib
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

MIGRATIONS = [
    """
    CREATE TABLE assessments (
        id TEXT PRIMARY KEY, target_input TEXT NOT NULL, target_url TEXT NOT NULL,
        scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
        scope_json TEXT NOT NULL, depth TEXT NOT NULL, status TEXT NOT NULL,
        stage_index INTEGER NOT NULL DEFAULT 0, progress INTEGER NOT NULL DEFAULT 0,
        pause_requested INTEGER NOT NULL DEFAULT 0, cancel_requested INTEGER NOT NULL DEFAULT 0,
        auth_json TEXT NOT NULL, tools_json TEXT NOT NULL, limits_json TEXT NOT NULL,
        created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, error TEXT,
        requests_made INTEGER NOT NULL DEFAULT 0, report_json TEXT
    );
    CREATE TABLE events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL REFERENCES assessments(id),
        ts TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, data_json TEXT
    );
    CREATE INDEX ix_events ON events(assessment_id, seq);
    CREATE TABLE nodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL REFERENCES assessments(id),
        url TEXT NOT NULL, label TEXT NOT NULL, parent_id INTEGER, depth INTEGER NOT NULL,
        status_code INTEGER, content_type TEXT, source TEXT NOT NULL, UNIQUE(assessment_id, url)
    );
    CREATE TABLE findings (
        id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES assessments(id),
        check_id TEXT NOT NULL, dedupe_key TEXT NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL,
        owasp TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, status TEXT NOT NULL,
        source TEXT NOT NULL, location TEXT NOT NULL, observation TEXT NOT NULL, remediation TEXT NOT NULL,
        cwe TEXT, created_at TEXT NOT NULL, UNIQUE(assessment_id, dedupe_key)
    );
    CREATE TABLE evidence (
        id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(id), assessment_id TEXT NOT NULL,
        method TEXT NOT NULL, url TEXT NOT NULL, status_code INTEGER, excerpt TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE coverage (
        assessment_id TEXT NOT NULL REFERENCES assessments(id), check_id TEXT NOT NULL, name TEXT NOT NULL,
        owasp TEXT NOT NULL, method TEXT NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL,
        PRIMARY KEY(assessment_id, check_id)
    );
    CREATE TABLE tool_runs (
        assessment_id TEXT NOT NULL REFERENCES assessments(id), tool TEXT NOT NULL, status TEXT NOT NULL,
        detail TEXT NOT NULL, started_at TEXT, finished_at TEXT, PRIMARY KEY(assessment_id, tool)
    );
    CREATE TABLE tool_prefs (tool TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
    CREATE TABLE tool_status (
        tool TEXT PRIMARY KEY, installed INTEGER NOT NULL, path TEXT, version TEXT, detail TEXT, checked_at TEXT NOT NULL
    );
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        assessment_id TEXT, detail TEXT
    );
    """,
    # v2 (V4 advisory AI): additive tables only; scan tables are untouched.
    """
    CREATE TABLE ai_config (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE ai_consent (
        project TEXT NOT NULL, provider TEXT NOT NULL, disclosure_version TEXT NOT NULL,
        granted_at TEXT NOT NULL, revoked_at TEXT, PRIMARY KEY(project, provider)
    );
    CREATE TABLE ai_runs (
        id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES assessments(id), project TEXT NOT NULL,
        finding_id TEXT, feature TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
        provider TEXT, model TEXT, prompt_version TEXT NOT NULL, evidence_rev TEXT NOT NULL, cache_key TEXT NOT NULL,
        input_refs_json TEXT NOT NULL, question TEXT, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
        error TEXT, input_tokens INTEGER, output_tokens INTEGER, latency_ms INTEGER, runtime_json TEXT
    );
    CREATE INDEX ix_ai_runs ON ai_runs(assessment_id, created_at);
    CREATE INDEX ix_ai_runs_cache ON ai_runs(cache_key, status);
    CREATE TABLE ai_results (
        run_id TEXT PRIMARY KEY REFERENCES ai_runs(id), output_json TEXT NOT NULL, provenance_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL, edited_text TEXT, edited_at TEXT
    );
    CREATE TABLE ai_reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES ai_runs(id), assessment_id TEXT NOT NULL,
        finding_id TEXT, decision TEXT NOT NULL, note TEXT, reviewer TEXT NOT NULL, created_at TEXT NOT NULL
    );
    """,
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.RLock()
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            version = self._conn.execute("PRAGMA user_version").fetchone()[0]
            for i, sql in enumerate(MIGRATIONS[version:], start=version + 1):
                self._conn.executescript("BEGIN;" + sql + f"PRAGMA user_version={i};COMMIT;")

    @contextmanager
    def tx(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, args)
            return cur.lastrowid

    def audit(self, action: str, assessment_id: str | None = None, detail: dict | None = None, actor: str = "local-user"):
        self.x(
            "INSERT INTO audit(ts, actor, action, assessment_id, detail) VALUES(?,?,?,?,?)",
            (now(), actor, action, assessment_id, json.dumps(detail or {})),
        )
