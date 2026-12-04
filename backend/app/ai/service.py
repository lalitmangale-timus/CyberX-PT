"""Advisory AI service: configuration, consent, status, a job queue separate from scan jobs, caching and human review.

The service only READS assessment records. It never writes to findings, evidence, coverage or tool tables,
never calls the scanner, and nothing a model returns is executed.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
import uuid

from ..assessments.service import TERMINAL, ApiError
from ..db import Database, now
from . import analysis
from .evidence import PROMPT_VERSION, OutputRejected, build_packet, build_prompt, evidence_rev, output_schema, parse_output, project_of
from .providers import PROVIDERS, Cancelled, ProviderError, build_provider, is_local_url, mask_key, norm_url, trusted_endpoints

FEATURES = {
    "evidence_review": ("AI evidence review", "finding"),
    "remediation": ("Suggested fix", "finding"),
    "coverage_review": ("Coverage analysis", "assessment"),
    "report_summary": ("AI report summary", "assessment"),
    "recon_summary": ("Attack-surface summary", "assessment"),
    "assistant": ("Read-only assistant", "assessment"),
}
STATE_LABEL = {"llm_active": "LLM active", "ml_only": "ML only", "rule_based_fallback": "Rule-based fallback",
               "disabled": "Disabled", "unavailable": "Unavailable"}
DISCLOSURE_VERSION = "1"
DISCLOSURE = ("Cloud processing sends a redacted copy of this project's stored findings, evidence excerpts, coverage and "
              "tool-run summaries to the selected provider. Secrets, session values, emails and similar personal data are "
              "redacted first, but target URLs, page paths and technical details are included. The provider's own data "
              "retention terms apply. Nothing is sent until you consent, and consent can be revoked at any time.")
DEFAULTS = {
    "enabled": True, "provider": "ollama",
    "models": {p: (os.environ.get("WS_OLLAMA_MODEL", "") if p == "ollama" else v[3]) for p, v in PROVIDERS.items()},
    "base_urls": {p: v[1] for p, v in PROVIDERS.items()},
    "timeout_s": 180, "max_retries": 1, "max_output_tokens": 2000,
    "allow_rule_based": True, "cloud_enabled": False,
    "features": {f: True for f in FEATURES},
}
LIMITATIONS = [
    "Advisory only: generated text can be wrong or incomplete and must be reviewed by a human.",
    "It does not confirm, suppress or change any finding, severity, confidence or status.",
    "It is based only on the stored, redacted evidence listed under input references; no new requests were made.",
]
RUN_STATES = ("queued", "running", "completed", "failed", "cancelled")


class AIService:
    def __init__(self, db: Database, provider_factories: dict | None = None, trusted_extra: list[str] | None = None):
        self.db = db
        self.factories = provider_factories
        extra = trusted_extra if trusted_extra is not None else [x.strip() for x in os.environ.get("WS_AI_TRUSTED_ENDPOINTS", "").split(",") if x.strip()]
        self.trusted = trusted_endpoints(extra)
        self.q: queue.Queue = queue.Queue()
        self.cancels: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._health: dict = {}
        self.db.x("UPDATE ai_runs SET status='failed', error='Interrupted by a server restart.', finished_at=? WHERE status IN ('queued','running')", (now(),))
        threading.Thread(target=self._loop, daemon=True, name="ws-ai-jobs").start()

    # ------------------------------------------------------------ config
    def config(self) -> dict:
        cfg = json.loads(json.dumps(DEFAULTS))
        for r in self.db.q("SELECT key, value_json FROM ai_config"):
            v = json.loads(r["value_json"])
            if isinstance(cfg.get(r["key"]), dict) and isinstance(v, dict):
                cfg[r["key"]].update({k: x for k, x in v.items() if k in cfg[r["key"]]})
            elif r["key"] in cfg:
                cfg[r["key"]] = v
        return cfg

    def public_config(self) -> dict:
        cfg = self.config()
        cfg["providers"] = [{"id": p, "label": v[0], "kind": "local" if p in ("ollama", "local_openai") else "cloud",
                             "key": mask_key(v[2]), "trusted_endpoints": sorted(self.trusted[p])} for p, v in PROVIDERS.items()]
        cfg["feature_labels"] = {k: v[0] for k, v in FEATURES.items()}
        cfg["disclosure"] = {"version": DISCLOSURE_VERSION, "text": DISCLOSURE}
        return cfg

    def update_config(self, patch: dict) -> dict:
        cur = self.config()
        for k, v in patch.items():
            if k not in DEFAULTS or v is None:
                continue
            if k == "provider" and v not in PROVIDERS:
                raise ApiError(400, "bad_provider", "Unknown provider.")
            if k == "base_urls":
                for p, u in v.items():
                    if p not in PROVIDERS:
                        raise ApiError(400, "bad_provider", "Unknown provider.")
                    if norm_url(u) not in self.trusted[p]:
                        raise ApiError(400, "untrusted_endpoint", f"{p} endpoint is not on the administrator's trusted list (WS_AI_TRUSTED_ENDPOINTS).")
                    v[p] = norm_url(u)
            if k in ("models", "features") and any(x not in DEFAULTS[k] for x in v):
                raise ApiError(400, "bad_key", f"Unknown {k} entry.")
            if k == "models" and any(not isinstance(m, str) or len(m) > 200 for m in v.values()):
                raise ApiError(400, "bad_model", "Invalid model name.")
            if isinstance(DEFAULTS[k], dict):
                merged = {**cur[k], **v}
            else:
                merged = v
            if k == "timeout_s":
                merged = max(10, min(600, int(v)))
            if k == "max_retries":
                merged = max(0, min(2, int(v)))
            if k == "max_output_tokens":
                merged = max(256, min(8000, int(v)))
            self.db.x("INSERT INTO ai_config(key, value_json, updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                      (k, json.dumps(merged), now()))
        self._health.clear()
        self._st = None
        self.db.audit("ai_config_updated", None, {k: v for k, v in patch.items() if k != "base_urls"})
        return self.public_config()

    def _provider(self, cfg: dict, name: str | None = None):
        name = name or cfg["provider"]
        url = cfg["base_urls"].get(name, "")
        if not url or norm_url(url) not in self.trusted[name]:
            raise ApiError(400, "untrusted_endpoint", "No trusted endpoint is configured for this provider.")
        return build_provider(name, url, float(cfg["timeout_s"]), self.factories)

    def _is_cloud(self, cfg: dict, name: str) -> bool:
        return not is_local_url(cfg["base_urls"].get(name, ""))

    # ------------------------------------------------------------ status
    def provider_health(self, cfg: dict, refresh: bool = False) -> dict:
        name, model = cfg["provider"], cfg["models"].get(cfg["provider"], "")
        key = (name, model, cfg["base_urls"].get(name))
        h = self._health.get(key)
        if h and not refresh and time.monotonic() - h["_t"] < 30:
            return h
        if self._is_cloud(cfg, name) and not cfg["cloud_enabled"]:
            h = {"reachable": None, "model_available": False, "detail": "Cloud providers are turned off in AI settings."}
        else:
            try:
                p = self._provider(cfg)
                env = PROVIDERS[name][2]
                if env and self._is_cloud(cfg, name) and not os.environ.get(env):
                    raise ProviderError("no_key", f"API key not configured (set {env} on the server).")
                models = p.models()
                usable = [m["id"] for m in models if m.get("usable")]
                ok = bool(model) and model in usable
                h = {"reachable": True, "model_available": ok, "models": usable[:50],
                     "detail": "Model available." if ok else ("No model selected." if not model else f"Model '{model}' is not available from this provider.")}
            except ProviderError as e:
                h = {"reachable": False, "model_available": False, "detail": e.message}
            except ApiError as e:
                h = {"reachable": False, "model_available": False, "detail": e.message}
        h["_t"] = time.monotonic()
        self._health[key] = h
        return h

    def status(self, refresh: bool = False) -> dict:
        c = getattr(self, "_st", None)
        if c and not refresh and time.monotonic() - c[0] < 5:
            return c[1]
        out = self._status(refresh)
        self._st = (time.monotonic(), out)
        return out

    def _status(self, refresh: bool) -> dict:
        cfg = self.config()
        name = cfg["provider"]
        ml = analysis.ml_status(analysis.ml_dir())
        h = self.provider_health(cfg, refresh) if cfg["enabled"] else {"reachable": None, "model_available": False, "detail": "AI features are disabled."}
        if not cfg["enabled"]:
            state = "disabled"
        elif h["model_available"]:
            state = "llm_active"
        elif ml["available"]:
            state = "ml_only"
        elif cfg["allow_rule_based"]:
            state = "rule_based_fallback"
        else:
            state = "unavailable"
        model = cfg["models"].get(name, "")
        runtime = {"offload": "unknown"}
        if h.get("model_available") and name in ("ollama", "local_openai"):
            try:
                runtime = self._provider(cfg).runtime(model)
            except Exception:
                pass
        elif self._is_cloud(cfg, name):
            runtime = {"offload": "not applicable (remote service)"}
        last = self.db.one("SELECT id, feature, provider, model, finished_at, latency_ms, input_tokens, output_tokens FROM ai_runs "
                           "WHERE status='completed' AND mode='llm' ORDER BY finished_at DESC, rowid DESC LIMIT 1")
        test = self.db.one("SELECT value_json FROM ai_config WHERE key='_last_test'")
        return {"state": state, "label": STATE_LABEL[state], "provider": name, "provider_label": PROVIDERS[name][0], "model": model,
                "location": "cloud" if self._is_cloud(cfg, name) else "local", "health": {k: v for k, v in h.items() if k != "_t"},
                "runtime": runtime, "gpu": analysis.gpu_info(), "ml": {k: v for k, v in ml.items() if k != "contract"},
                "last_success": dict(last) if last else None, "last_test": json.loads(test["value_json"]) if test else None,
                "queue": {s: self.db.one("SELECT COUNT(*) c FROM ai_runs WHERE status=?", (s,))["c"] for s in ("queued", "running")}}

    def models(self, name: str) -> dict:
        if name not in PROVIDERS:
            raise ApiError(404, "not_found", "Unknown provider.")
        cfg = self.config()
        if self._is_cloud(cfg, name) and not cfg["cloud_enabled"]:
            raise ApiError(403, "cloud_disabled", "Cloud providers are turned off in AI settings.")
        try:
            return {"provider": name, "models": self._provider(cfg, name).models()}
        except ProviderError as e:
            raise ApiError(502, e.code, e.message)

    def test_connection(self, name: str, model: str) -> dict:
        """Connection test with SYNTHETIC data only; no project data is sent."""
        cfg = self.config()
        if name not in PROVIDERS:
            raise ApiError(404, "not_found", "Unknown provider.")
        if self._is_cloud(cfg, name) and not cfg["cloud_enabled"]:
            raise ApiError(403, "cloud_disabled", "Turn on cloud providers in AI settings before testing a cloud provider.")
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}, "echo": {"type": "string"}}, "required": ["ok", "echo"], "additionalProperties": False}
        out = {"provider": name, "model": model, "synthetic": True, "at": now()}
        try:
            p = self._provider(cfg, name)
            r = p.generate("You are a connectivity test. Reply with JSON only.",
                           'Synthetic connectivity test (no customer data). Reply {"ok": true, "echo": "cyberxpt"}.',
                           schema, 64, threading.Event(), model=model)
            d = json.loads(r.text)
            out.update(ok=d.get("ok") is True, latency_ms=r.latency_ms, input_tokens=r.input_tokens, output_tokens=r.output_tokens,
                       runtime=r.runtime, detail="Model returned the expected JSON." if d.get("ok") is True else "Unexpected reply.")
        except ProviderError as e:
            out.update(ok=False, error=e.code, detail=e.message)
        except (ValueError, AttributeError):
            out.update(ok=False, error="malformed_output", detail="Model reply was not valid JSON.")
        self.db.x("INSERT INTO ai_config(key, value_json, updated_at) VALUES('_last_test',?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                  (json.dumps(out), now()))
        self._health.clear()
        self._st = None
        return out

    # ------------------------------------------------------------ consent (per project = scheme://host:port)
    def _assessment(self, aid: str):
        a = self.db.one("SELECT * FROM assessments WHERE id=?", (aid,))
        if not a:
            raise ApiError(404, "not_found", "Assessment not found.")
        return a

    def consent(self, aid: str) -> dict:
        project = project_of(self._assessment(aid))
        rows = self.db.q("SELECT provider, granted_at, disclosure_version FROM ai_consent WHERE project=? AND revoked_at IS NULL", (project,))
        return {"project": project, "granted": {r["provider"]: r["granted_at"] for r in rows if r["disclosure_version"] == DISCLOSURE_VERSION},
                "disclosure": {"version": DISCLOSURE_VERSION, "text": DISCLOSURE}}

    def set_consent(self, aid: str, provider: str, grant: bool, accepted_version: str | None) -> dict:
        if provider not in PROVIDERS:
            raise ApiError(400, "bad_provider", "Unknown provider.")
        project = project_of(self._assessment(aid))
        if grant:
            if accepted_version != DISCLOSURE_VERSION:
                raise ApiError(400, "disclosure_required", "Accept the current data disclosure to grant consent.")
            self.db.x("INSERT INTO ai_consent(project, provider, disclosure_version, granted_at, revoked_at) VALUES(?,?,?,?,NULL) "
                      "ON CONFLICT(project, provider) DO UPDATE SET disclosure_version=excluded.disclosure_version, granted_at=excluded.granted_at, revoked_at=NULL",
                      (project, provider, DISCLOSURE_VERSION, now()))
        else:
            self.db.x("UPDATE ai_consent SET revoked_at=? WHERE project=? AND provider=?", (now(), project, provider))
        self.db.audit("ai_consent_" + ("granted" if grant else "revoked"), aid, {"project": project, "provider": provider})
        return self.consent(aid)

    # ------------------------------------------------------------ runs
    def create_run(self, aid: str, feature: str, finding_id: str | None, question: str | None, mode: str, force: bool) -> dict:
        if feature not in FEATURES:
            raise ApiError(400, "bad_feature", "Unknown AI feature.")
        cfg = self.config()
        if not cfg["enabled"]:
            raise ApiError(409, "ai_disabled", "AI features are disabled in AI settings.")
        if not cfg["features"].get(feature, False):
            raise ApiError(409, "feature_disabled", f"{FEATURES[feature][0]} is turned off in AI settings.")
        a = self._assessment(aid)
        if a["status"] not in TERMINAL:
            raise ApiError(409, "assessment_active", "AI review runs only after the assessment has finished; scanning is never affected.")
        project = project_of(a)
        if FEATURES[feature][1] == "finding":
            if not finding_id or not self.db.one("SELECT 1 FROM findings WHERE id=? AND assessment_id=?", (finding_id, aid)):
                raise ApiError(404, "finding_not_in_assessment", "That finding does not belong to this assessment.")
        else:
            finding_id = None
        if feature == "assistant":
            question = (question or "").strip()
            if not question or len(question) > 500:
                raise ApiError(400, "bad_question", "Ask a question of 1 to 500 characters.")
        else:
            question = None
        if mode == "rule_based":
            if not cfg["allow_rule_based"] or feature not in analysis.RULE_BASED_FEATURES:
                raise ApiError(409, "rule_based_unavailable", "No rule-based variant is available for this feature.")
            provider = model = None
        else:
            provider = cfg["provider"]
            model = cfg["models"].get(provider, "")
            if not model:
                raise ApiError(409, "no_model", "Select a model on the AI Intelligence page first.")
            if self._is_cloud(cfg, provider):
                if not cfg["cloud_enabled"]:
                    raise ApiError(403, "cloud_disabled", "Cloud providers are turned off in AI settings.")
                if provider not in self.consent(aid)["granted"]:
                    raise ApiError(403, "consent_required", f"Consent is required before sending this project's evidence to {PROVIDERS[provider][0]}.")
        rev = evidence_rev(self.db, aid)
        key = hashlib.sha256(json.dumps([project, aid, feature, finding_id, question, rev, provider, model, PROMPT_VERSION, mode]).encode()).hexdigest()
        if not force:
            hit = self.db.one("SELECT id FROM ai_runs WHERE cache_key=? AND status='completed' ORDER BY finished_at DESC, rowid DESC LIMIT 1", (key,))
            if hit:
                return {**self.run(hit["id"]), "cached": True}
        packet = build_packet(self.db, aid, feature, finding_id, question)
        rid = "AI-" + uuid.uuid4().hex[:12]
        self.db.x("INSERT INTO ai_runs(id, assessment_id, project, finding_id, feature, status, mode, provider, model, prompt_version, evidence_rev, "
                  "cache_key, input_refs_json, question, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (rid, aid, project, finding_id, feature, "queued", mode, provider, model, PROMPT_VERSION, rev, key,
                   json.dumps(sorted(packet.refs)), packet.data.get("question"), now()))
        self.db.audit("ai_run_queued", aid, {"run": rid, "feature": feature, "mode": mode, "provider": provider, "model": model})
        with self._lock:
            self.cancels[rid] = threading.Event()
        self.q.put(rid)
        return {**self.run(rid), "cached": False}

    def cancel(self, rid: str) -> dict:
        r = self._run_row(rid)
        if r["status"] not in ("queued", "running"):
            raise ApiError(409, "not_active", "Only queued or running AI jobs can be cancelled.")
        with self._lock:
            ev = self.cancels.get(rid)
        if ev:
            ev.set()
        if r["status"] == "queued":
            self.db.x("UPDATE ai_runs SET status='cancelled', finished_at=? WHERE id=? AND status='queued'", (now(), rid))
        return self.run(rid)

    def _run_row(self, rid: str):
        r = self.db.one("SELECT * FROM ai_runs WHERE id=?", (rid,))
        if not r:
            raise ApiError(404, "not_found", "AI run not found.")
        return r

    def run(self, rid: str) -> dict:
        r = dict(self._run_row(rid))
        r["input_refs"] = json.loads(r.pop("input_refs_json"))
        r["runtime"] = json.loads(r.pop("runtime_json") or "null")
        r.pop("cache_key", None)
        r["feature_label"] = FEATURES[r["feature"]][0]
        r["mode_label"] = "AI (LLM)" if r["mode"] == "llm" else "Rule-based (not AI)"
        res = self.db.one("SELECT * FROM ai_results WHERE run_id=?", (rid,))
        r["result"] = None if not res else {"output": json.loads(res["output_json"]), "provenance": json.loads(res["provenance_json"]),
                                            "limitations": json.loads(res["limitations_json"]), "edited_text": res["edited_text"], "edited_at": res["edited_at"]}
        reviews = [dict(x) for x in self.db.q("SELECT decision, note, reviewer, created_at FROM ai_reviews WHERE run_id=? ORDER BY id", (rid,))]
        r["reviews"] = reviews
        r["review"] = next((x for x in reversed(reviews) if x["decision"] != "edited"), None)
        return r

    def runs(self, aid: str | None, finding_id: str | None, feature: str | None, limit: int) -> dict:
        where, args = ["1=1"], []
        for col, v in (("assessment_id", aid), ("finding_id", finding_id), ("feature", feature)):
            if v:
                where.append(f"{col}=?")
                args.append(v)
        rows = self.db.q(f"SELECT id FROM ai_runs WHERE {' AND '.join(where)} ORDER BY created_at DESC, rowid DESC LIMIT ?", (*args, limit))
        return {"items": [self.run(r["id"]) for r in rows]}

    def review(self, rid: str, decision: str, note: str | None) -> dict:
        r = self._run_row(rid)
        if r["status"] != "completed":
            raise ApiError(409, "not_completed", "Only completed results can be reviewed.")
        self.db.x("INSERT INTO ai_reviews(run_id, assessment_id, finding_id, decision, note, reviewer, created_at) VALUES(?,?,?,?,?,?,?)",
                  (rid, r["assessment_id"], r["finding_id"], decision, (note or "")[:1000], "local-user", now()))
        self.db.audit("ai_review", r["assessment_id"], {"run": rid, "decision": decision})
        return self.run(rid)

    def edit(self, rid: str, text: str) -> dict:
        r = self._run_row(rid)
        if r["feature"] != "report_summary" or r["status"] != "completed":
            raise ApiError(409, "not_editable", "Only completed report summaries can be edited.")
        self.db.x("UPDATE ai_results SET edited_text=?, edited_at=? WHERE run_id=?", (text[:8000], now(), rid))
        self.db.x("INSERT INTO ai_reviews(run_id, assessment_id, finding_id, decision, note, reviewer, created_at) VALUES(?,?,?,?,?,?,?)",
                  (rid, r["assessment_id"], None, "edited", "Summary text edited before export.", "local-user", now()))
        return self.run(rid)

    # ------------------------------------------------------------ worker (one job at a time; separate from the scan worker)
    def _loop(self):
        while True:
            rid = self.q.get()
            try:
                self._execute(rid)
            except Exception as e:  # never let a job crash the worker
                self.db.x("UPDATE ai_runs SET status='failed', error=?, finished_at=? WHERE id=? AND status IN ('queued','running')",
                          (f"Internal error: {type(e).__name__}", now(), rid))
            finally:
                with self._lock:
                    self.cancels.pop(rid, None)

    def _finish(self, rid: str, status: str, error: str | None = None, **kw):
        cols = ", ".join(f"{k}=?" for k in kw)
        self.db.x(f"UPDATE ai_runs SET status=?, error=?, finished_at=?{', ' + cols if cols else ''} WHERE id=?",
                  (status, error, now(), *kw.values(), rid))

    def _execute(self, rid: str):
        r = self._run_row(rid)
        if r["status"] != "queued":
            return
        with self._lock:
            cancel = self.cancels.get(rid) or threading.Event()
        if cancel.is_set():
            return self._finish(rid, "cancelled")
        self.db.x("UPDATE ai_runs SET status='running', started_at=? WHERE id=?", (now(), rid))
        aid, feature = r["assessment_id"], r["feature"]
        if evidence_rev(self.db, aid) != r["evidence_rev"]:
            return self._finish(rid, "failed", "Evidence changed after the job was queued; run it again.")
        provenance = {"mode": r["mode"], "provider": r["provider"], "model": r["model"], "prompt_version": r["prompt_version"],
                      "evidence_revision": r["evidence_rev"], "generated_at": None}
        if r["mode"] == "rule_based":
            out = analysis.rule_based(self.db, aid, feature, r["finding_id"])
            provenance.update(generated_at=now(), generator="CyberX PT deterministic rules (not AI)")
            self._store(rid, out, provenance, ["Rule-based text from stored records; no AI model was used."] + LIMITATIONS[1:])
            return self._finish(rid, "completed", latency_ms=0)
        cfg = self.config()
        packet = build_packet(self.db, aid, feature, r["finding_id"], r["question"])
        system, user = build_prompt(feature, packet)
        try:
            provider = self._provider(cfg, r["provider"])
        except ApiError as e:
            return self._finish(rid, "failed", e.message)
        attempts, res = int(cfg["max_retries"]) + 1, None
        for i in range(attempts):
            if cancel.is_set():
                return self._finish(rid, "cancelled")
            try:
                res = provider.generate(system, user, output_schema(feature), int(cfg["max_output_tokens"]), cancel, model=r["model"])
                break
            except Cancelled:
                return self._finish(rid, "cancelled")
            except ProviderError as e:
                if not e.retryable or i == attempts - 1:
                    return self._finish(rid, "failed", f"{e.code}: {e.message}")
                if cancel.wait(min(4, 1 + i * 2)):
                    return self._finish(rid, "cancelled")
        if cancel.is_set():
            return self._finish(rid, "cancelled")
        usage = dict(input_tokens=res.input_tokens, output_tokens=res.output_tokens, latency_ms=res.latency_ms, runtime_json=json.dumps(res.runtime))
        try:
            out = parse_output(res.text, feature, packet.refs)
        except OutputRejected as e:
            return self._finish(rid, "failed", f"{e.code}: {e.message}", **usage)
        provenance.update(generated_at=now(), generator=f"{PROVIDERS[r['provider']][0]} · {r['model']}", redactions=packet.redactions,
                          location="cloud" if self._is_cloud(cfg, r["provider"]) else "local")
        self._store(rid, out, provenance, LIMITATIONS)
        self._finish(rid, "completed", **usage)

    def _store(self, rid: str, out: dict, provenance: dict, limitations: list[str]):
        self.db.x("INSERT OR REPLACE INTO ai_results(run_id, output_json, provenance_json, limitations_json) VALUES(?,?,?,?)",
                  (rid, json.dumps(out), json.dumps(provenance), json.dumps(limitations)))

    def wait(self, rid: str, timeout: float = 30) -> dict:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            r = self.run(rid)
            if r["status"] not in ("queued", "running"):
                return r
            time.sleep(0.05)
        return self.run(rid)
