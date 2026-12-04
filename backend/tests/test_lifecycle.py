"""Phase 2-4: API contract, lifecycle, scope enforcement, findings/evidence, coverage, exports, persistence.
Targets only the local lab fixture (127.0.0.1) under an explicit lab policy. Tools use mock adapters here."""
import csv
import io
import json
import time

from fastapi.testclient import TestClient

from app.assessments.owasp import CHECKS
from app.main import create_app
from tests.conftest import H, make_settings


def _start(client, target, depth="Quick"):
    r = client.post("/api/assessments", json={"target": target, "depth": depth, "authorization_confirmed": True}, headers=H)
    assert r.status_code == 201, r.text
    return r.json()


def _wait(client, aid, timeout=60, until=("completed", "partial", "cancelled", "failed")):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        a = client.get(f"/api/assessments/{aid}").json()
        if a["status"] in until and (a["status"] not in ("completed", "partial", "cancelled", "failed") or aid not in client.app_state.svc.jobs):
            return a
        time.sleep(0.1)
    raise AssertionError(f"timeout waiting for {until}; last={a['status']}")


def test_fresh_install_is_empty(client):
    assert client.get("/api/assessments").json() == {"items": [], "total": 0, "limit": 20, "offset": 0}
    tools = client.get("/api/tools").json()["tools"]
    assert [t["name"] for t in tools] == ["Nmap", "Nuclei", "SQLMap", "FFUF", "SearchSploit", "Semgrep", "Docker"]
    assert [t["enabled"] for t in tools] == [True, True, True, True, True, False, True]  # mockup defaults
    labels = {t["name"]: t["ready_label"] for t in tools}
    assert labels["Semgrep"] == "Disabled" and labels["SQLMap"] == "Analyst only" and labels["Docker"] == "Environment only"
    assert [t["classification"] for t in tools] == ["Web discovery", "Web assessment", "Web assessment", "Web discovery",
                                                     "Reference only", "Requires source code", "Infrastructure"]


def test_rejections(client, lab):
    cases = [
        ({"target": lab, "authorization_confirmed": False}, 403, "authorization_required"),
        ({"target": "ftp://example.com", "authorization_confirmed": True}, 400, "unsupported_protocol"),
        ({"target": "https://a:b@example.com", "authorization_confirmed": True}, 400, "credentials_in_url"),
        ({"target": "http://169.254.169.254/latest/meta-data", "authorization_confirmed": True}, 403, "blocked_address"),
        ({"target": "http://10.0.0.1/", "authorization_confirmed": True}, 403, "private_address"),
        ({"target": "http://127.0.0.1:1/", "authorization_confirmed": True}, 403, "blocked_address"),  # the server itself
        ({"target": "http://no-such-host.invalid/", "authorization_confirmed": True}, 400, "dns_failure"),
        ({"target": lab, "depth": "Insane", "authorization_confirmed": True}, 400, "validation_error"),
        ({"depth": "Quick", "authorization_confirmed": True}, 400, "validation_error"),
    ]
    for body, status, code in cases:
        r = client.post("/api/assessments", json=body, headers=H)
        assert (r.status_code, r.json()["error"]["code"]) == (status, code), (body, r.text)
    assert client.post("/api/assessments", json={"target": lab, "authorization_confirmed": True}).status_code == 403  # no CSRF header
    assert client.get("/api/assessments", headers={"Host": "evil.example"}).status_code == 400  # DNS rebinding guard
    assert client.get("/api/assessments/does-not-exist").status_code == 404
    assert client.get("/api/assessments").json()["total"] == 0


def test_private_target_rejected_without_lab_policy(tmp_path, lab):
    with TestClient(create_app(make_settings(tmp_path, lab=False))) as c:
        r = c.post("/api/assessments", json={"target": lab, "authorization_confirmed": True}, headers=H)
        assert r.status_code == 403 and r.json()["error"]["code"] == "private_address"


def test_full_assessment_against_lab(client, lab, lab_log):
    a = _start(client, lab + "/", "Standard")
    assert a["status"] in ("queued", "running") and a["scope"]["origins"] == [lab]
    assert a["authorization"]["confirmed"] is True and a["authorization"]["confirmed_at"]
    a = _wait(client, a["id"])
    aid = a["id"]
    assert a["status"] in ("completed", "partial"), a
    assert a["progress"] == 100 and a["stage_index"] == 4

    # safety: GET/HEAD only, robots + unsafe links respected, nothing out of scope
    methods = {m for m, _, _ in lab_log}
    paths = [p for _, p, _ in lab_log]
    assert methods <= {"GET", "HEAD"}
    assert not any(p.startswith(("/private", "/logout", "/account/delete")) for p in paths), paths
    assert "/redirect-out" in paths  # requested, but its off-site redirect must not be followed
    assert all(h.get("User-Agent", "").startswith("CyberX-PT/") for _, _, h in lab_log)
    assert a["requests_made"] <= a["limits"]["max_requests"]

    # findings: real, deduplicated, with evidence
    items = client.get(f"/api/assessments/{aid}/findings?limit=500").json()["items"]
    by_check = {}
    for f in items:
        by_check.setdefault(f["check_id"], []).append(f)
    expected = {"headers.csp": "Medium", "headers.framing": "Low", "cookies.attributes": "Medium", "errors.verbose": "Low",
                "listing.directory": "Medium", "cors.policy": "High", "forms.password_transport": "High",
                "integrity.sri": "Low", "disclosure.version": "Low", "transport.https": "Medium", "content.sensitive_files": "High"}
    for cid, sev in expected.items():
        assert cid in by_check, (cid, sorted(by_check))
        assert by_check[cid][0]["severity"] == sev, (cid, by_check[cid][0])
    assert len(by_check["headers.csp"]) == 1  # aggregated, not one per page
    assert len(by_check["cookies.attributes"]) == 1  # only 'sessionid' lacks attributes; 'theme' is compliant
    for f in items:
        assert f["evidence_ids"], f
        assert f["severity"] in ("Critical", "High", "Medium", "Low", "Info") and f["confidence"] and f["remediation"] and f["source"]
    sess = client.get(f"/api/assessments/{aid}/findings/{by_check['cookies.attributes'][0]['id']}").json()
    assert "s3cr3t-value" not in json.dumps(sess) and "sessionid=<redacted>" in sess["evidence"][0]["excerpt"]
    tb = client.get(f"/api/assessments/{aid}/findings/{by_check['errors.verbose'][0]['id']}").json()
    assert "Traceback" in tb["evidence"][0]["excerpt"] and tb["location"] == "/api/error"
    # mock tool output is labelled and never presented as real
    for f in items:
        if "Nuclei" in f["source"] or "SearchSploit" in f["source"]:
            assert "mock adapter" in f["source"] and f["observation"].startswith("[Mock adapter output")
            assert f["status"] == "candidate"
    sens = by_check["content.sensitive_files"][0]
    assert sens["location"] == "/.git/HEAD" and "CyberX PT verification" in sens["source"]

    # coverage: every catalog check present, no 'passed' wording
    cov = client.get(f"/api/assessments/{aid}/coverage").json()
    assert {c["check_id"] for c in cov["checks"]} == set(CHECKS)
    assert {c["result"] for c in cov["checks"]} <= {"no_issue", "finding", "not_tested", "failed", "skipped", "not_applicable", "manual_review"}
    res = {c["check_id"]: c["result"] for c in cov["checks"]}
    assert res["tool.sqlmap"] == "not_tested" and res["tool.semgrep"] == "not_applicable" and res["injection.active"] == "not_tested"
    assert res["manual.csrf"] == "manual_review" and res["manual.file_upload"] == "manual_review"
    assert cov["owasp_version"] == "OWASP Top 10:2025" and len(cov["owasp"]) == 10
    assert any("robots.txt" in x for x in cov["limitations"])
    assert "passed" not in json.dumps(cov).lower()

    # tool states
    tools = {t["name"]: t for t in a["tools"]}
    assert tools["SQLMap"]["status"] == "analyst_only" and tools["Semgrep"]["status"] == "disabled"
    assert tools["Docker"]["status"] == "environment_only" and tools["Nuclei"]["status"] == "completed"
    assert tools["FFUF"]["status"] == "completed" and tools["Nmap"]["status"] == "completed"

    # live map is built from discovered nodes
    labels = {n["label"] for n in a["map"]["nodes"]}
    assert {"login", "about"} <= labels and a["counts"]["pages"] >= 5

    # events: stages in order, real messages, end marker
    evs = client.get(f"/api/assessments/{aid}/events").json()["items"]
    stages = [e["message"] for e in evs if e["kind"] == "stage"]
    assert stages == ["Target analysis started", "Web crawling started", "Security checks started", "Evidence review started"]
    assert evs[-1]["kind"] == "end"
    assert any("Out-of-scope redirect not followed" in e["message"] for e in evs)

    # SSE replays the same events and ends
    with client.stream("GET", f"/api/assessments/{aid}/stream") as s:
        body = "".join(s.iter_text())
    assert body.count("data: {\"seq\"") == len(evs) and "event: end" in body

    # CSV export matches the persisted assessment and is formula-safe
    r = client.get(f"/api/assessments/{aid}/report.csv")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.text.lstrip("﻿"))))
    assert rows[1] == ["Assessment ID", aid] and rows[3] == ["Approved scope", lab]
    for row in rows:
        for cell in row:
            assert not cell.startswith(("=", "+", "-", "@")), cell
    ids = {f["id"] for f in items}
    assert ids <= {row[0] for row in rows if row}
    assert any(row and row[0] == "Limitations" for row in rows)


def test_csv_formula_injection_from_target_content(client, lab):
    a = _wait(client, _start(client, lab)["id"])
    svc = client.app_state.svc
    from app.assessments.job import Job
    Job(svc.db, a["id"]).finding(check_id="errors.verbose", title="=HYPERLINK(\"http://x\",\"y\")", owasp="A10", severity="Low",
                                 confidence="High", location="@SUM(1)", observation="+cmd", remediation="-x", dedupe_key="inj")
    text = client.get(f"/api/assessments/{a['id']}/report.csv").text
    assert "'=HYPERLINK" in text and "'@SUM(1)" in text and "'+cmd" in text and "'-x" in text


def test_pause_resume_cancel_keeps_partial_results(client, lab, lab_log):
    from tests.fixtures.lab_server import LabHandler
    LabHandler.slow_delay = 0.3
    a = _start(client, lab + "/slow/0", "Deep")
    aid = a["id"]
    _wait(client, aid, until=("running",))
    time.sleep(1.0)
    r = client.post(f"/api/assessments/{aid}/pause", headers=H)
    assert r.status_code == 200 and r.json()["pause_requested"]
    a = _wait(client, aid, until=("paused",), timeout=15)
    n_paused = len(lab_log)
    time.sleep(1.0)
    assert len(lab_log) == n_paused, "requests were sent while paused"
    assert client.post(f"/api/assessments/{aid}/pause", headers=H).status_code == 409  # invalid transition
    assert client.put("/api/tools/preferences", json={"enabled": {"Nmap": False}}, headers=H).status_code == 409  # frozen
    assert client.post("/api/assessments", json={"target": lab, "authorization_confirmed": True}, headers=H).status_code == 409
    client.post(f"/api/assessments/{aid}/resume", headers=H)
    _wait(client, aid, until=("running",))
    time.sleep(0.8)
    client.post(f"/api/assessments/{aid}/cancel", headers=H)
    a = _wait(client, aid)
    assert a["status"] == "cancelled" and a["progress"] < 100
    assert a["counts"]["pages"] >= 2  # partial inventory retained
    cov = client.get(f"/api/assessments/{aid}/coverage").json()["checks"]
    assert any(c["detail"] == "Not reached: assessment cancelled" for c in cov)
    assert client.post(f"/api/assessments/{aid}/resume", headers=H).status_code == 409
    LabHandler.slow_delay = 0.0


def test_unreachable_target_fails_honestly(client):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here now
    a = _wait(client, _start(client, f"http://127.0.0.1:{port}/")["id"])
    assert a["status"] == "failed" and "could not be reached" in a["error"]
    assert a["counts"]["findings"] == 0
    assert client.get(f"/api/assessments/{a['id']}/findings").json()["total"] == 0


def test_tool_preferences_persist_and_reset(client):
    r = client.put("/api/tools/preferences", json={"enabled": {"Semgrep": True, "Nmap": False}}, headers=H)
    t = {x["name"]: x for x in r.json()["tools"]}
    assert t["Semgrep"]["enabled"] and t["Semgrep"]["ready_label"] == "Source required" and not t["Semgrep"]["eligible"]
    assert not t["Nmap"]["enabled"] and t["Nmap"]["ready_label"] == "Disabled"
    assert client.put("/api/tools/preferences", json={"enabled": {"Metasploit": True}}, headers=H).status_code == 400
    t = {x["name"]: x for x in client.post("/api/tools/preferences/reset", headers=H).json()["tools"]}
    assert [t[n]["enabled"] for n in ("Nmap", "Semgrep")] == [True, False]


def test_registry_reports_missing_tools(tmp_path):
    from app.db import Database
    from app.tool_registry.registry import ToolDef, ToolRegistry
    reg = ToolRegistry(Database(":memory:"), [str(tmp_path)], mock=False)
    d = reg.detect_one(ToolDef("Nmap", "definitely-not-installed-ws", "", "", "runnable", ("--version",), None))
    assert d["installed"] is False and "not found" in d["detail"]


def test_persistence_and_restart_recovery(tmp_path, lab):
    s = make_settings(tmp_path)
    with TestClient(create_app(s)) as c:
        c.app_state = c.app.state
        aid = _wait(c, _start(c, lab)["id"])["id"]
        c.app.state.db.x("UPDATE assessments SET status='running' WHERE id=?", (aid,))  # simulate a crash mid-run
    with TestClient(create_app(s)) as c2:
        a = c2.get(f"/api/assessments/{aid}").json()
        assert a["status"] == "failed" and "server restart" in a["error"]
        assert c2.get(f"/api/assessments/{aid}/findings").json()["total"] > 0  # results retained
        assert c2.get("/api/assessments").json()["total"] == 1


def test_https_lab_tls_checks(client, tmp_path, lab_log):
    import shutil
    import subprocess

    import pytest
    from tests.fixtures.lab_server import start_tls
    if not shutil.which("openssl"):
        pytest.skip("openssl not available to create a self-signed lab certificate")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10", "-subj", "/CN=127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    srv, port = start_tls(str(cert), str(key))
    try:
        a = _wait(client, _start(client, f"https://127.0.0.1:{port}/", "Quick")["id"])
        assert a["status"] in ("completed", "partial"), a
        items = client.get(f"/api/assessments/{a['id']}/findings?limit=500").json()["items"]
        titles = {f["title"]: f for f in items}
        assert titles["TLS certificate not trusted"]["severity"] == "High"
        assert "Missing HTTP Strict Transport Security" in titles
        assert "transport.https" not in {f["check_id"] for f in items}  # non-default port: twin not in scope
        cov = {c["check_id"]: c for c in client.get(f"/api/assessments/{a['id']}/coverage").json()["checks"]}
        assert cov["tls.certificate"]["result"] == "finding" and "NOT trusted" in cov["tls.certificate"]["detail"]
        assert any("without certificate verification" in x for x in client.get(f"/api/assessments/{a['id']}/coverage").json()["limitations"])
        assert a["counts"]["pages"] >= 3  # crawl continued after the untrusted certificate was recorded
    finally:
        srv.shutdown()
