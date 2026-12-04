"""Deterministic (non-AI) analysis: coverage denominators, rule-based risk ranking, history correlation,
rule-based fallback text, ML availability and GPU presence. None of this is labelled as AI output."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import time

from ..assessments.owasp import CATEGORIES
from ..db import Database

TESTED = ("no_issue", "finding")
SEV_W = {"Critical": 10.0, "High": 7.0, "Medium": 4.0, "Low": 2.0, "Info": 0.5}
CONF_W = {"High": 1.0, "Medium": 0.7, "Low": 0.4}


def coverage_stats(db: Database, aid: str) -> dict:
    """Every percentage states its numerator and denominator. not_applicable checks are excluded from the denominator."""
    rows = [dict(r) for r in db.q("SELECT check_id, name, owasp, method, result FROM coverage WHERE assessment_id=?", (aid,))]
    by = {}
    for r in rows:
        by[r["result"]] = by.get(r["result"], 0) + 1
    applicable = [r for r in rows if r["result"] != "not_applicable"]
    tested = [r for r in applicable if r["result"] in TESTED]
    auto = [r for r in applicable if r["method"] in ("automated", "tool")]
    auto_tested = [r for r in auto if r["result"] in TESTED]
    cats = []
    for code, name, _ in CATEGORIES:
        cr = [r for r in applicable if r["owasp"] == code]
        ct = [r for r in cr if r["result"] in TESTED]
        cats.append({"owasp": code, "name": name, "tested": len(ct), "applicable": len(cr),
                     "state": "no checks" if not cr else "tested" if len(ct) == len(cr) else "partly tested" if ct else "not tested"})
    pct = lambda n, d: round(100 * n / d, 1) if d else None
    gaps = [{"ref": "cov:" + r["check_id"], "name": r["name"], "owasp": r["owasp"], "result": r["result"]}
            for r in applicable if r["result"] not in TESTED]
    return {
        "method": "deterministic", "total_checks": len(rows), "by_result": by,
        "applicable": {"denominator": len(applicable), "tested": len(tested), "percent": pct(len(tested), len(applicable))},
        "automatable": {"denominator": len(auto), "tested": len(auto_tested), "percent": pct(len(auto_tested), len(auto))},
        "owasp_categories": {"denominator": 10, "with_any_tested_check": sum(1 for c in cats if c["tested"]), "items": cats},
        "gaps": gaps,
        "note": "'Tested' means the check ran (no issue observed or finding raised). It is not a pass, and manual-review items are untested.",
    }


def risk_ranking(db: Database, aid: str) -> dict:
    """Transparent rule-based prioritisation. It never changes severity, confidence or any CVSS data."""
    items = []
    for f in db.q("SELECT id, title, severity, confidence, source, location, check_id FROM findings WHERE assessment_id=?", (aid,)):
        ev = db.one("SELECT COUNT(*) c FROM evidence WHERE finding_id=?", (f["id"],))["c"]
        sw, cw = SEV_W.get(f["severity"], 0.5), CONF_W.get(f["confidence"], 0.4)
        src = f["source"] or ""
        candidate = any(t in src for t in ("Nuclei", "SearchSploit")) and "verification" not in src  # unconfirmed tool output
        score = round(sw * cw * (0.8 if candidate else 1.0) * (1.0 if ev else 0.6), 2)
        items.append({"finding_id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
                      "priority_score": score, "factors": {"severity_weight": sw, "confidence_weight": cw,
                                                           "unconfirmed_tool_candidate": candidate, "evidence_items": ev}})
    items.sort(key=lambda x: (-x["priority_score"], x["title"]))
    return {"method": "rule-based (deterministic)", "formula": "severity_weight × confidence_weight × 0.8 if unconfirmed tool candidate × 0.6 if no evidence",
            "items": items, "note": "Priority order only. Severity, confidence and CVSS are unchanged; this is not an ML prediction."}


def history(db: Database, aid: str, project: str) -> dict:
    """Correlate this assessment with earlier finished assessments of the SAME project (scheme://host:port) only."""
    a = db.one("SELECT created_at FROM assessments WHERE id=?", (aid,))
    prev = db.q("SELECT id, created_at, status FROM assessments WHERE scheme||'://'||host||':'||port=? AND id<>? AND created_at<=? "
                "AND status IN ('completed','partial','cancelled','failed') ORDER BY created_at DESC LIMIT 20", (project, aid, a["created_at"]))
    cur = {r["dedupe_key"]: dict(r) for r in db.q("SELECT id, dedupe_key, title, severity FROM findings WHERE assessment_id=?", (aid,))}
    seen: dict[str, list[str]] = {}
    for p in prev:
        for r in db.q("SELECT dedupe_key FROM findings WHERE assessment_id=?", (p["id"],)):
            seen.setdefault(r["dedupe_key"], []).append(p["id"])
    last = {r["dedupe_key"]: dict(r) for r in db.q("SELECT dedupe_key, title, severity FROM findings WHERE assessment_id=?", (prev[0]["id"],))} if prev else {}
    out = [{"finding_id": f["id"], "title": f["title"], "severity": f["severity"],
            "state": "recurring" if k in seen else "new", "previous_occurrences": len(seen.get(k, []))} for k, f in cur.items()]
    gone = [{"title": v["title"], "severity": v["severity"], "state": "not observed in this assessment"} for k, v in last.items() if k not in cur]
    return {"method": "deterministic", "project": project, "previous_assessments": len(prev), "findings": out, "not_observed_since_last": gone,
            "note": "A finding not observed again is not proof of a fix: coverage and depth may differ between assessments."}


# ---------------------------------------------------------------- rule-based fallbacks (explicit, never labelled AI)

def rule_based(db: Database, aid: str, feature: str, finding_id: str | None) -> dict:
    if feature in ("evidence_review", "remediation"):
        f = db.one("SELECT * FROM findings WHERE id=? AND assessment_id=?", (finding_id, aid))
        evs = [e["id"] for e in db.q("SELECT id FROM evidence WHERE finding_id=?", (finding_id,))]
        refs = [f["id"], *evs]
        if feature == "remediation":
            return {"summary": f"Stored CyberX PT remediation guidance for '{f['title']}'.",
                    "facts": [{"text": f"Observed: {f['observation'][:400]}", "evidence_refs": refs}],
                    "hypotheses": [], "recommendations": [{"text": f["remediation"][:700], "evidence_refs": [f["id"]]}],
                    "unknowns": ["Application-specific constraints are not known to the rule set."],
                    "manual_checks": ["Re-run the assessment after applying the fix and confirm the finding is no longer raised."]}
        verdict = "evidence_supports_finding" if evs and f["confidence"] in ("High", "Medium") else "evidence_inconclusive"
        return {"summary": f"Rule check: {len(evs)} evidence item(s), confidence '{f['confidence']}', source '{f['source']}'.",
                "facts": [{"text": f"{len(evs)} stored evidence item(s) for this finding.", "evidence_refs": refs}],
                "hypotheses": [], "recommendations": [], "verdict": verdict,
                "unknowns": ["A rule-based check cannot judge the content of the evidence."],
                "manual_checks": ["Open the evidence and confirm the observation against the live application within the authorized scope."]}
    st = coverage_stats(db, aid)
    if feature == "coverage_review":
        gaps = st["gaps"]
        return {"summary": f"{st['applicable']['tested']} of {st['applicable']['denominator']} applicable checks ran; {len(gaps)} need follow-up.",
                "facts": [{"text": f"{g['name']}: {g['result'].replace('_', ' ')}", "evidence_refs": [g["ref"]]} for g in gaps[:12]],
                "hypotheses": [], "recommendations": [], "unknowns": [],
                "manual_checks": [f"Manually review: {g['name']}" for g in gaps if g["result"] == "manual_review"][:12]}
    rows = db.q("SELECT id, title, severity FROM findings WHERE assessment_id=? ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
                "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END LIMIT 8", (aid,))
    counts = {}
    for r in db.q("SELECT severity FROM findings WHERE assessment_id=?", (aid,)):
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
    if feature == "report_summary":
        sev = ", ".join(f"{v} {k}" for k, v in counts.items()) or "no findings"
        return {"summary": f"The assessment recorded {sev}. {st['applicable']['tested']} of {st['applicable']['denominator']} applicable checks ran; "
                           f"{len(st['gaps'])} require follow-up or manual review.",
                "facts": [{"text": f"{r['severity']}: {r['title']}", "evidence_refs": [r["id"]]} for r in rows],
                "hypotheses": [], "recommendations": [], "unknowns": ["Areas listed as not tested or manual review were not assessed."], "manual_checks": []}
    if feature == "recon_summary":
        n = db.one("SELECT COUNT(*) c FROM nodes WHERE assessment_id=?", (aid,))["c"]
        tools = db.q("SELECT tool, status FROM tool_runs WHERE assessment_id=?", (aid,))
        return {"summary": f"{n} page(s) discovered; {sum(1 for t in tools if t['status'] == 'completed')} tool run(s) completed.",
                "facts": [{"text": f"{t['tool']}: {t['status']}", "evidence_refs": ["tool:" + t["tool"]]} for t in tools],
                "hypotheses": [], "recommendations": [], "unknowns": [], "manual_checks": []}
    raise ValueError("no rule-based variant")


RULE_BASED_FEATURES = {"evidence_review", "remediation", "coverage_review", "report_summary", "recon_summary"}


# ---------------------------------------------------------------- ML (HEAVEN) adapter contract

ML_CONTRACT = {
    "models": ["HEAVEN ExtraTrees finding-risk classifier", "HEAVEN TF-IDF NVD similarity model"],
    "input": "per finding: check_id, owasp, cwe, severity, confidence, source, redacted observation text",
    "output": "risk_probability in [0,1] and optional NVD reference IDs, with model_version and artifact sha256",
    "artifact_requirements": "WS_ML_ARTIFACT_DIR/manifest.json listing each file with sha256, origin and version, in a format "
                             "with a safe loader (pickle/joblib are refused: unsafe deserialization).",
    "guarantees": "Advisory ranking only; never changes severity, confidence or CVSS; no automatic retraining.",
}
SAFE_FORMATS: set[str] = set()  # no safe loader is implemented yet: an adapter contract only


def ml_status(artifact_dir: str) -> dict:
    base = {"contract": ML_CONTRACT, "available": False}
    if not artifact_dir:
        return {**base, "state": "unavailable", "detail": "No HEAVEN ML artifacts are installed (WS_ML_ARTIFACT_DIR not set). No model is simulated."}
    d = pathlib.Path(artifact_dir)
    man = d / "manifest.json"
    if not man.is_file():
        return {**base, "state": "unavailable", "detail": "manifest.json not found in the artifact directory."}
    try:
        files = json.loads(man.read_text(encoding="utf-8")).get("files", [])
    except (OSError, ValueError):
        return {**base, "state": "unavailable", "detail": "manifest.json is not valid JSON."}
    for f in files:
        p = d / str(f.get("path", ""))
        if not p.is_file() or p.resolve().parent != d.resolve():
            return {**base, "state": "unavailable", "detail": f"Artifact missing or outside the directory: {f.get('path')}"}
        if hashlib.sha256(p.read_bytes()).hexdigest() != f.get("sha256"):
            return {**base, "state": "unavailable", "detail": f"SHA-256 mismatch for {f.get('path')}; artifact not trusted."}
        if p.suffix.lower() in (".pkl", ".pickle", ".joblib"):
            return {**base, "state": "unavailable", "detail": f"{p.name}: pickle/joblib artifacts are refused (unsafe deserialization)."}
        if p.suffix.lower() not in SAFE_FORMATS:
            return {**base, "state": "unavailable", "detail": f"{p.name}: no safe loader for this format is implemented."}
    return {**base, "state": "unavailable", "detail": "Artifacts verified, but no inference adapter is implemented."}


# ---------------------------------------------------------------- GPU presence (not usage)

_GPU: dict = {}


def gpu_info() -> dict:
    """GPU presence from nvidia-smi. Presence says nothing about whether a model runs on it."""
    if _GPU and time.monotonic() - _GPU["_t"] < 300:
        return {k: v for k, v in _GPU.items() if k != "_t"}
    out = {"present": None, "devices": [], "detail": "nvidia-smi not found; GPU presence unknown."}
    exe = shutil.which("nvidia-smi")
    if exe:
        try:
            r = subprocess.run([exe, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
                               capture_output=True, text=True, timeout=10, shell=False)
            devs = [dict(zip(("name", "memory_mib", "driver"), [x.strip() for x in line.split(",")])) for line in r.stdout.splitlines() if line.strip()]
            out = {"present": bool(devs), "devices": devs, "detail": "Reported by nvidia-smi." if devs else "nvidia-smi reported no devices."}
        except (OSError, subprocess.SubprocessError):
            out = {"present": None, "devices": [], "detail": "nvidia-smi failed; GPU presence unknown."}
    _GPU.clear()
    _GPU.update(out, _t=time.monotonic())
    return out


def ml_dir() -> str:
    return os.environ.get("WS_ML_ARTIFACT_DIR", "")
