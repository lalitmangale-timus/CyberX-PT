"""Assessment worker: runs the five stages and emits real progress events.

Isolation boundary: the worker talks to the outside world only through ScopedClient (HTTP), check_tls
(TLS handshake) and the reviewed tool adapters (fixed argv). It can be moved to a separate process
because all state goes through Job/Database.
"""
from __future__ import annotations

import json
import os
import re
import threading
import traceback
from urllib.parse import urlsplit

from ..db import Database, now
from ..evidence.redact import redact_text
from ..security.http_client import BudgetExceeded, ScopedClient
from ..security.scope import Scope, ScopeError, ScopePolicy, Target
from ..tool_registry import mock_outputs as mock
from ..tool_registry.adapters import (FfufAdapter, NmapAdapter, NucleiAdapter, SearchSploitAdapter, ToolCancelled,
                                      WORDLIST, run_process, tmpfile)
from ..tool_registry.registry import TOOLS, nuclei_templates_dir
from . import checks
from .crawler import crawl, label_for, parse_page, parse_robots
from .job import Cancelled, Job
from .owasp import CHECKS, STATIC_LIMITATIONS


WORDLIST_SIZE = sum(1 for line in WORDLIST.read_text(encoding="utf-8").splitlines() if line.strip())


class Fatal(Exception):
    pass


SENSITIVE = {
    ".git/HEAD": (lambda r: r.text.startswith("ref:") or re.fullmatch(r"[0-9a-f]{40}\s*", r.text or "") is not None,
                  "Git repository metadata exposed", "High", lambda r: r.text[:80]),
    ".env": (lambda r: re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", r.text) is not None and "html" not in r.content_type,
             "Environment file exposed", "High",
             lambda r: "Keys present (values not stored): " + ", ".join(re.findall(r"(?m)^([A-Z][A-Z0-9_]{2,})=", r.text)[:12])),
    "config.php.bak": (lambda r: "<?php" in r.text, "Configuration backup exposed", "High", lambda r: "PHP source returned (content not stored)"),
    "db.sql": (lambda r: re.search(r"CREATE TABLE|INSERT INTO", r.text, re.I) is not None, "Database dump exposed", "High",
               lambda r: "SQL statements returned (content not stored)"),
    "backup.zip": (lambda r: r.body.startswith(b"PK\x03\x04"), "Backup archive exposed", "High", lambda r: "ZIP signature returned (content not stored)"),
    "phpinfo.php": (lambda r: "phpinfo()" in r.text or "PHP Version" in r.text, "phpinfo() page exposed", "Medium",
                    lambda r: (re.search(r"PHP Version [\w.]+", r.text) or re.search("phpinfo", r.text)).group(0)),
    "server-status": (lambda r: "Apache Server Status" in r.text, "Server status page exposed", "Medium", lambda r: "Apache Server Status page"),
    ".DS_Store": (lambda r: r.body[:8] == b"\x00\x00\x00\x01Bud1", ".DS_Store file exposed", "Low", lambda r: "Bud1 signature (content not stored)"),
    "elmah.axd": (lambda r: "Error Log for" in r.text, "ELMAH error log exposed", "Medium", lambda r: "ELMAH error log page"),
    "trace.axd": (lambda r: "Application Trace" in r.text, "ASP.NET trace exposed", "Medium", lambda r: "Application Trace page"),
    "swagger.json": (lambda r: '"swagger"' in r.text, "API specification publicly accessible", "Info", lambda r: "Swagger document returned"),
    "openapi.json": (lambda r: '"openapi"' in r.text, "API specification publicly accessible", "Info", lambda r: "OpenAPI document returned"),
}


class Worker(threading.Thread):
    def __init__(self, db: Database, job: Job, target: Target, scope: Scope, policy: ScopePolicy, limits: dict,
                 tools: list[dict], mock_tools: bool, on_done, transport=None):
        super().__init__(name=f"ws-worker-{job.id}", daemon=True)
        self.db, self.job, self.target, self.scope, self.policy = db, job, target, scope, policy
        self.limits, self.tools, self.mock, self.on_done = limits, {t["name"]: t for t in tools}, mock_tools, on_done
        self.partial = False
        self.client = ScopedClient(scope, policy, limits, before_request=job.checkpoint,
                                   on_event=lambda k, m, d: job.event(k, m, d), transport=transport)

    # ------------------------------------------------------------ lifecycle
    def run(self) -> None:
        status, error = "completed", None
        try:
            self.db.x("UPDATE assessments SET status='running', started_at=? WHERE id=?", (now(), self.job.id))
            self.pipeline()
        except Cancelled:
            status = "cancelled"
            self.job.event("control", "Assessment cancelled; partial results retained")
        except Fatal as e:
            status, error = "failed", str(e)
            self.job.event("error", f"Assessment failed: {e}")
        except ScopeError as e:
            status, error = "failed", f"Scope check failed: {e}"
            self.job.event("error", error)
        except Exception as e:  # pragma: no cover - defensive
            status, error = "failed", f"Internal error ({type(e).__name__}); partial results retained"
            self.job.event("error", error)
            traceback.print_exc()
        finally:
            try:
                self.finish(status, error)
            finally:
                self.client.close()
                self.on_done(self.job.id)

    def finish(self, status: str, error: str | None) -> None:
        reason = {"cancelled": "Not reached: assessment cancelled", "failed": "Not reached: assessment failed"}.get(status, "Not run")
        for cid in CHECKS:
            if not self.job.covered(cid):
                self.job.cover(cid, "not_tested", reason)
        for r in self.db.q("SELECT tool, status FROM tool_runs WHERE assessment_id=?", (self.job.id,)):
            if r["status"] in ("queued", "running"):
                self.job.tool_run(r["tool"], "cancelled" if r["status"] == "running" else "skipped",
                                  "Stopped by user" if status == "cancelled" else reason)
        if status == "completed" and self.partial:
            status = "partial"
        self.job.set_requests(self.client.requests_made)
        report = {"limitations": STATIC_LIMITATIONS + self.job.limitations, "requests": self.client.requests_made,
                  "technologies": [f"{p} {v}" for p, v in self.job.tech], "generated_at": now()}
        done = status in ("completed", "partial")
        self.db.x("UPDATE assessments SET status=?, error=?, finished_at=?, report_json=?, pause_requested=0, "
                  "progress=CASE WHEN ? THEN 100 ELSE progress END, stage_index=CASE WHEN ? THEN 4 ELSE stage_index END WHERE id=?",
                  (status, error, now(), json.dumps(report), done, done, self.job.id))
        self.job.event("end", {"completed": "Report ready", "partial": "Report ready (partial coverage — see limitations)",
                               "cancelled": "Assessment stopped", "failed": "Assessment ended with an error"}[status], {"status": status})

    # ------------------------------------------------------------ pipeline
    def pipeline(self) -> None:
        j, t = self.job, self.target
        self.init_tools()
        # Stage 0 — Target analysis
        j.progress(0, 2)
        j.event("stage", "Target analysis started")
        ips = [t.host] if t.is_ip else self.scope.approved_ips
        if self.client._transport is None:
            ips = self.policy.resolve(t.host, t.port) if not t.is_ip else ips
            if t.is_ip:
                self.policy.check_ip(t.host, t.port)
        j.event("scope", f"Scope approved: {', '.join(self.scope.origins)} ({len(ips)} address(es) validated)")
        self.safe(["tls.certificate"], lambda: checks.check_tls(j, self.client, t, ips[0]))
        try:
            root_resp = self.client.get(t.url)
        except (Cancelled, ScopeError, BudgetExceeded):
            raise
        except Exception as e:
            raise Fatal(f"Target could not be reached ({type(e).__name__})")
        root = parse_page(t.url, 0, root_resp)
        j.node(t.url, t.host, None, 0, root_resp.status, root_resp.content_type, "target")
        j.event("target", f"Target responded with HTTP {root_resp.status}" + (f" after {len(root_resp.redirects)} redirect(s)" if root_resp.redirects else ""))
        if root_resp.blocked_redirect:
            j.limitations.append(f"Target redirects outside the approved scope ({redact_text(root_resp.blocked_redirect, 120)}); not followed.")
        j.progress(0, 8)
        disallow = []
        try:
            rr = self.client.get(t.origin + "/robots.txt")
            if rr.status == 200 and "html" not in rr.content_type:
                disallow = parse_robots(rr.text)
                j.event("robots", f"robots.txt: {len(disallow)} disallowed path(s) will be respected")
        except (Cancelled, BudgetExceeded):
            raise
        except Exception:
            pass
        ctx = checks.Ctx(job=j, client=self.client, target=t, root=root, pages=[root])
        j.progress(0, 12)
        self.run_tool("Nmap", lambda b: self.tool_nmap(b, ips[0]))
        j.progress(0, 20)

        # Stage 1 — Web crawling
        j.progress(1, 20)
        j.event("stage", "Web crawling started")
        ctx.pages = crawl(j, self.client, root, self.limits, disallow, progress=lambda f: j.progress(1, 20 + 15 * f))
        j.event("crawl", f"{len(ctx.pages)} page(s) in inventory")
        self.run_tool("FFUF", lambda b: self.tool_ffuf(b, ctx))
        if not j.covered("content.sensitive_files"):
            j.cover("content.sensitive_files", "not_tested", self.tool_reason("FFUF"))
        j.progress(1, 40)

        # Stage 2 — Security checks
        j.progress(2, 40)
        j.event("stage", "Security checks started")
        steps = [
            (["transport.https"], lambda: checks.check_transport(ctx)),
            (["headers.csp", "headers.framing", "headers.hsts", "headers.nosniff", "headers.referrer"], lambda: checks.check_headers(ctx)),
            (["errors.verbose", "listing.directory"], lambda: checks.check_errors_and_listing(ctx)),
            (["cors.policy"], lambda: checks.check_cors(ctx)),
            (["cookies.attributes"], lambda: checks.check_cookies(ctx)),
            (["disclosure.version"], lambda: checks.check_disclosure(ctx)),
            (["forms.password_transport", "manual.csrf", "manual.authentication", "manual.file_upload", "integrity.sri"],
             lambda: checks.check_forms_and_integrity(ctx)),
        ]
        for i, (ids, fn) in enumerate(steps):
            self.safe(ids, fn)
            j.progress(2, 40 + 30 * (i + 1) / len(steps))
        j.event("checks", "Built-in posture checks finished")
        self.run_tool("Nuclei", lambda b: self.tool_nuclei(b))
        j.progress(2, 76)
        self.run_tool("SearchSploit", lambda b: self.tool_searchsploit(b))
        for tool, cid in (("Nmap", "tool.nmap"), ("Nuclei", "tool.nuclei"), ("SearchSploit", "tool.searchsploit")):
            if not j.covered(cid):
                j.cover(cid, "not_tested", self.tool_reason(tool))
        j.cover("injection.active", "not_tested", "No injection payloads are sent automatically. SQLMap validation is analyst-controlled in an authorized lab.")
        j.cover("manual.access_control", "manual_review", "Authorization and object-level access control require authenticated, role-aware manual testing.")
        j.cover("manual.business_logic", "manual_review", "Business logic cannot be assessed from a URL; requires analyst review.")
        j.cover("logging.alerting", "not_tested", "Logging and alerting cannot be observed from outside the application.")
        j.progress(2, 80)

        # Stage 3 — Evidence review
        j.progress(3, 82)
        j.event("stage", "Evidence review started")
        n = self.db.one("SELECT COUNT(*) c FROM findings WHERE assessment_id=?", (j.id,))["c"]
        ev = self.db.one("SELECT COUNT(*) c FROM evidence WHERE assessment_id=?", (j.id,))["c"]
        j.event("review", f"{n} finding(s) with {ev} evidence item(s) after de-duplication and redaction")
        if self.db.one("SELECT 1 FROM coverage WHERE assessment_id=? AND result IN ('failed','skipped')", (j.id,)):
            self.partial = True
        j.progress(3, 95)
        j.progress(4, 98)

    def safe(self, ids: list[str], fn) -> None:
        try:
            fn()
        except Cancelled:
            raise
        except BudgetExceeded as e:
            self.partial = True
            for cid in ids:
                if not self.job.covered(cid):
                    self.job.cover(cid, "skipped", f"Not run: {e}")
            self.job.event("budget", f"Skipped: {e}")
        except Exception as e:
            self.partial = True
            for cid in ids:
                if not self.job.covered(cid):
                    self.job.cover(cid, "failed", f"Check error: {type(e).__name__}")
            self.job.event("error", f"Check {ids[0]} failed: {type(e).__name__}")

    # ------------------------------------------------------------ tools
    def init_tools(self) -> None:
        for td in TOOLS:
            t = self.tools[td.name]
            if not t["enabled"]:
                st, d = "disabled", "Disabled in tool configuration"
            elif not t["installed"]:
                st, d = "not_installed", t.get("detail") or "Not installed"
            elif td.role == "source_required":
                st, d = "not_applicable", "No source code supplied; URL-only assessment"
            elif td.role == "analyst_only":
                st, d = "analyst_only", "Never run automatically; analyst-controlled validation in an authorized lab only"
            elif td.role == "environment":
                st, d = "environment_only", "Environment capability, not a vulnerability scanner"
            elif not t["eligible"]:
                st, d = "skipped", t.get("detail") or "Not eligible"
            else:
                st, d = "queued", "Waiting for its stage"
            self.job.tool_run(td.name, st, d)
        self.job.cover("tool.sqlmap", "not_tested", "Analyst-controlled validation only; never run automatically.")
        sem = self.tools["Semgrep"]
        self.job.cover("tool.semgrep", "not_applicable", "Static analysis needs user-supplied source code; a URL is insufficient."
                       if sem["enabled"] else "Disabled; also requires user-supplied source code.")

    def tool_status(self, name: str) -> str:
        r = self.db.one("SELECT status, detail FROM tool_runs WHERE assessment_id=? AND tool=?", (self.job.id, name))
        return r["status"] if r else "skipped"

    def tool_reason(self, name: str) -> str:
        r = self.db.one("SELECT status, detail FROM tool_runs WHERE assessment_id=? AND tool=?", (self.job.id, name))
        return f"{name} not run: {r['detail']}" if r else f"{name} not run"

    def run_tool(self, name: str, fn) -> None:
        if self.tool_status(name) != "queued":
            return
        self.job.checkpoint()
        if self.client._transport is None and not self.target.is_ip:  # re-validate scope right before launch
            self.policy.resolve(self.target.host, self.target.port)
        self.job.tool_run(name, "running", f"Running against {self.target.origin}")
        self.job.event("tool", f"{name} started" + (" (mock adapter)" if self.mock else ""))
        binary = self.tools[name].get("path") or name.lower()
        try:
            status, detail = fn(binary)
        except ToolCancelled:
            self.job.tool_run(name, "cancelled", "Stopped by user")
            raise Cancelled()
        except (Cancelled, BudgetExceeded):
            raise
        except Exception as e:
            status, detail = "failed", f"{type(e).__name__}: {redact_text(str(e), 200)}"
        if status == "failed":
            self.partial = True
        self.job.tool_run(name, status, detail)
        self.job.event("tool", f"{name} {status}: {detail}")

    def _exec(self, args: list[str], seconds: int) -> tuple[int, str, str, bool]:
        return run_process(args, seconds, lambda: self.job.cancelled)

    def _src(self, name: str) -> str:
        return f"{name} (mock adapter)" if self.mock else name

    def _add(self, name: str, f: dict) -> None:
        if self.mock:
            f = {**f, "observation": mock.MOCK_PREFIX + f["observation"]}
        self.job.finding(source=self._src(name), **f)

    def tool_nmap(self, binary: str, ip: str) -> tuple[str, str]:
        secs = min(self.limits["tool_seconds"], 180)
        if self.mock:
            rc, out, err, to = 0, mock.nmap(ip, self.target.port), "", False
        else:
            rc, out, err, to = self._exec(NmapAdapter().args(binary, ip, self.target.port, secs), secs + 15)
        if to:
            return "failed", f"Timed out after {secs}s"
        res = NmapAdapter().parse(out)
        for n in res.notes[:5]:
            self.job.event("tool", f"Nmap: {n}")
        self.job.tech.extend(x for x in res.tech if x not in self.job.tech)
        if rc != 0 and not res.notes:
            return "failed", f"Exit code {rc}: {redact_text(err.strip()[-200:], 200)}"
        self.job.cover("tool.nmap", "no_issue", "; ".join(res.notes[:3]) or "No service information returned")
        return "completed", "; ".join(res.notes[:2]) or "No open web service reported"

    def tool_ffuf(self, binary: str, ctx: checks.Ctx) -> tuple[str, str]:
        secs = min(self.limits["tool_seconds"], 240)
        if self.mock:
            data, rc, err, to = mock.ffuf(self.target.origin), 0, "", False
        else:
            out_file = tmpfile(".json")
            try:
                rc, _, err, to = self._exec(FfufAdapter().args(binary, self.target.origin, secs, out_file), secs + 20)
                with open(out_file, encoding="utf-8", errors="replace") as fh:
                    data = fh.read()
            finally:
                try:
                    os.unlink(out_file)
                except OSError:
                    pass
        res = FfufAdapter().parse(data, self.scope.url_in_scope)
        root_url = ctx.root.url
        for p in res.paths:
            self.job.node(p["url"], label_for(p["url"]), root_url, 1, p["status"], None, "ffuf")
        self.job.event("tool", f"FFUF discovered {len(res.paths)} path(s)")
        raised = 0
        for p in res.paths:
            rel = urlsplit(p["url"]).path.lstrip("/")
            spec = SENSITIVE.get(rel)
            if not spec or p["status"] != 200:
                continue
            verify, title, sev, excerpt = spec
            try:
                r = self.client.get(p["url"])
            except (Cancelled, BudgetExceeded):
                raise
            except Exception:
                continue
            if r.status == 200 and verify(r):
                raised += 1
                self.job.finding(check_id="content.sensitive_files", title=title, owasp="A02", severity=sev, confidence="High",
                                 cwe="CWE-538", location="/" + rel, source=f"{self._src('FFUF')} + CyberX PT verification",
                                 observation=f"Discovered by FFUF and verified by content signature. HTTP 200 for /{rel}.",
                                 remediation="Remove the file from the web root or block access to it, and rotate any secrets it contained.",
                                 dedupe_key=f"sensitive:{rel}", evidence=[("GET", r.url, r.status, excerpt(r))])
            else:
                self.job.event("tool", f"FFUF hit /{rel} not confirmed by content verification")
        self.job.cover("content.sensitive_files", "finding" if raised else "no_issue",
                       f"{len(res.paths)} path(s) discovered from a {WORDLIST_SIZE}-entry wordlist; {raised} sensitive file(s) verified.")
        if to:
            return "failed", f"Time limit of {secs}s reached; partial results kept"
        if rc not in (0,) and not res.paths:
            return "failed", f"Exit code {rc}: {redact_text(err.strip()[-200:], 200)}"
        return "completed", f"{len(res.paths)} path(s) discovered"

    def tool_nuclei(self, binary: str) -> tuple[str, str]:
        secs = self.limits["tool_seconds"]
        if self.mock:
            rc, out, err, to = 0, mock.nuclei(self.target.url), "", False
        else:
            listfile, kept, rejected = NucleiAdapter().safe_template_list(nuclei_templates_dir())
            if not listfile or not kept:
                self.job.cover("tool.nuclei", "not_tested", "No vetted GET/HEAD-only templates available.")
                return "skipped", "No vetted GET/HEAD-only templates available"
            self.job.event("tool", f"Nuclei: {kept} vetted GET/HEAD-only templates selected; {rejected} rejected (unsafe methods, payloads, OAST or code)")
            rc, out, err, to = self._exec(NucleiAdapter().args(binary, self.target.url, secs, listfile), secs)
        res = NucleiAdapter().parse(out, self.scope.url_in_scope)
        for n in res.notes[:8]:
            self.job.event("tool", n)
        for f in res.findings:
            self._add("Nuclei", f)
        self.job.cover("tool.nuclei", "finding" if res.findings else "no_issue",
                       f"{len(res.findings)} template match(es) from tags: {NucleiAdapter.INCLUDE_TAGS}" + ("; time limit reached" if to else ""))
        if to:
            return "failed", f"Time limit of {secs}s reached; {len(res.findings)} partial result(s) kept"
        if rc != 0 and not out.strip():
            return "failed", f"Exit code {rc}: {redact_text(err.strip()[-200:], 200)}"
        return "completed", f"{len(res.findings)} match(es)"

    def tool_searchsploit(self, binary: str) -> tuple[str, str]:
        tech = self.job.tech[:3]
        if not tech:
            self.job.cover("tool.searchsploit", "not_tested", "No product/version identified to look up.")
            return "skipped", "No product/version identified to look up"
        total, timeouts = 0, 0
        for product, version in tech:
            self.job.checkpoint()
            if self.mock:
                out = mock.searchsploit(product, version)
            else:
                rc, out, err, to = self._exec(SearchSploitAdapter().args(binary, product, version), 180)
                if to:
                    timeouts += 1
                    self.job.event("tool", f"SearchSploit lookup for {product} {version} timed out")
                    continue
            res = SearchSploitAdapter().parse(out, product, version)
            for f in res.findings:
                total += 1
                self._add("SearchSploit", f)
        self.job.cover("tool.searchsploit", "finding" if total else "no_issue",
                       f"Looked up {', '.join(f'{p} {v}' for p, v in tech)}; {total} reference candidate(s); {timeouts} timed out. Metadata only.")
        if timeouts == len(tech):
            return "failed", "All lookups timed out"
        return "completed", f"{len(tech)} lookup(s), {total} with references" + (f", {timeouts} timed out" if timeouts else "")
