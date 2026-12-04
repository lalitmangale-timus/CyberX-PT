"""Deterministic, non-destructive web posture checks. Every finding carries the observed evidence.

Active probes are limited to: one random not-found path (error handling), GET with an Origin header (CORS),
the http/https twin of the target origin (transport), and a TLS handshake (certificate/protocol).
"""
from __future__ import annotations

import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..evidence.redact import header_excerpt, redact_set_cookie, redact_text
from ..security.http_client import Resp, ScopedClient
from ..security.scope import Target, origin_of
from .crawler import Page
from .job import Job

SEC_HEADERS = ["content-security-policy", "x-frame-options", "strict-transport-security", "x-content-type-options",
               "referrer-policy", "server", "x-powered-by"]
ERROR_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback", "Low"),
    (re.compile(r"\bat [\w$.]+\([\w$]+\.java:\d+\)"), "Java stack trace", "Low"),
    (re.compile(r"(?:Fatal error|Warning|Parse error|Notice)</b>:.{0,200} on line <b>\d+", re.S), "PHP error with file path", "Low"),
    (re.compile(r"System\.[\w.]+Exception|Server Error in '/' Application"), ".NET exception details", "Low"),
    (re.compile(r"Werkzeug Debugger|You're seeing this error because you have <code>DEBUG = True"), "Framework debug page", "Medium"),
    (re.compile(r"SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|Unclosed quotation mark|pg_query\(\)|SQLite3::|sqlite3\.OperationalError", re.I),
     "Database error message", "Medium"),
]
LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /", re.I)
SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login|remember|user", re.I)
VERSION_RE = re.compile(r"([A-Za-z][\w\-]*)/(\d+(?:\.\d+)+)")
CORS_PROBE_ORIGIN = "https://cors-probe.cyberxpt.invalid"


@dataclass
class Ctx:
    job: Job
    client: ScopedClient
    target: Target
    root: Page
    pages: list[Page]
    extra: list[Resp] = field(default_factory=list)  # probe responses (also inspected for cookies/errors)

    def html_pages(self) -> list[Page]:
        return [p for p in self.pages if p.is_html and 200 <= p.resp.status < 400]

    def all_resps(self) -> list[Resp]:
        return [p.resp for p in self.pages] + self.extra


def _path(url: str) -> str:
    p = urlsplit(url)
    return (p.path or "/") + (f"?{p.query}" if p.query else "")


def _aggregate_header_check(c: Ctx, check_id: str, missing_fn, *, title, owasp, severity, remediation, cwe, header_names):
    pages = c.html_pages()
    if not pages:
        c.job.cover(check_id, "not_tested", "No successful HTML responses were available to inspect.")
        return
    missing = [p for p in pages if missing_fn(p.resp)]
    if not missing:
        c.job.cover(check_id, "no_issue", f"Present on all {len(pages)} HTML response(s) checked.")
        return
    paths = [_path(p.url) for p in missing]
    c.job.finding(
        check_id=check_id, title=title, owasp=owasp, severity=severity, confidence="High", cwe=cwe, location=paths[0],
        observation=f"Observed on {len(missing)} of {len(pages)} HTML response(s): {', '.join(paths[:8])}{' …' if len(paths) > 8 else ''}.",
        remediation=remediation, dedupe_key=check_id,
        evidence=[("GET", p.resp.url, p.resp.status, header_excerpt(p.resp.headers, header_names) or "(none of the relevant headers present)")
                  for p in missing[:3]],
    )
    c.job.cover(check_id, "finding", f"Missing on {len(missing)} of {len(pages)} HTML response(s).")


def _csp(r: Resp) -> str:
    v = r.header("content-security-policy") or ""
    m = re.search(r"<meta[^>]+http-equiv=[\"']?content-security-policy[\"']?[^>]*content=[\"']([^\"']+)", r.text[:200_000], re.I) \
        if r.content_type == "text/html" else None
    return v + (";" + m.group(1) if m else "")


def check_headers(c: Ctx) -> None:
    _aggregate_header_check(c, "headers.csp", lambda r: not _csp(r).strip(" ;"),
                            title="Missing Content Security Policy", owasp="A02", severity="Medium", cwe="CWE-693",
                            remediation="Define a restrictive Content Security Policy and test it before enforcement.",
                            header_names=["content-security-policy"])
    _aggregate_header_check(c, "headers.framing",
                            lambda r: not r.header("x-frame-options") and "frame-ancestors" not in _csp(r).lower(),
                            title="Missing anti-framing protection", owasp="A02", severity="Low", cwe="CWE-1021",
                            remediation="Apply CSP frame-ancestors (or X-Frame-Options) to restrict embedding.",
                            header_names=["x-frame-options", "content-security-policy"])
    if c.target.scheme == "https":
        _aggregate_header_check(c, "headers.hsts", lambda r: not r.url.startswith("https") or not r.header("strict-transport-security"),
                                title="Missing HTTP Strict Transport Security", owasp="A04", severity="Low", cwe="CWE-319",
                                remediation="Send Strict-Transport-Security with an appropriate max-age on HTTPS responses.",
                                header_names=["strict-transport-security"])
    else:
        c.job.cover("headers.hsts", "not_applicable", "Target is served over plain HTTP; HSTS only applies to HTTPS (see transport check).")
    _aggregate_header_check(c, "headers.nosniff", lambda r: (r.header("x-content-type-options") or "").lower().strip() != "nosniff",
                            title="Missing X-Content-Type-Options", owasp="A02", severity="Low", cwe="CWE-693",
                            remediation="Send 'X-Content-Type-Options: nosniff' on all responses.",
                            header_names=["x-content-type-options"])
    _aggregate_header_check(c, "headers.referrer", lambda r: not r.header("referrer-policy"),
                            title="Missing Referrer-Policy", owasp="A02", severity="Info", cwe="CWE-200",
                            remediation="Set a Referrer-Policy such as 'strict-origin-when-cross-origin' or stricter.",
                            header_names=["referrer-policy"])


def check_cookies(c: Ctx) -> None:
    seen: dict[str, tuple[Resp, str]] = {}
    for r in c.all_resps():
        for v in r.headers_all("set-cookie"):
            name = v.split("=", 1)[0].strip()
            if name and name not in seen:
                seen[name] = (r, v)
    if not seen:
        c.job.cover("cookies.attributes", "no_issue", "No cookies were set by the responses inspected.")
        return
    raised = 0
    for name, (r, v) in seen.items():
        attrs = [a.strip().lower() for a in v.split(";")[1:]]
        missing = []
        if r.url.startswith("https") and "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if not any(a.startswith("samesite") for a in attrs):
            missing.append("SameSite")
        if not missing:
            continue
        raised += 1
        sess = bool(SESSIONISH.search(name))
        c.job.finding(
            check_id="cookies.attributes", title="Cookie security attributes missing", owasp="A07",
            severity="Medium" if sess and ("HttpOnly" in missing or "Secure" in missing) else "Low", confidence="High",
            cwe="CWE-1004" if "HttpOnly" in missing else "CWE-1275", location=_path(r.url),
            observation=f"Cookie '{name}' is set without: {', '.join(missing)}." + (" The name suggests a session or authentication cookie." if sess else ""),
            remediation="Set Secure, HttpOnly and appropriate SameSite attributes.",
            dedupe_key=f"cookie:{name}", evidence=[("GET", r.url, r.status, "Set-Cookie: " + redact_set_cookie(v))])
    c.job.cover("cookies.attributes", "finding" if raised else "no_issue",
                f"{len(seen)} cookie(s) inspected; {raised} missing attributes." if raised else f"{len(seen)} cookie(s) inspected; attributes present.")


def check_disclosure(c: Ctx) -> None:
    hits: dict[str, tuple[Resp, str]] = {}
    for r in c.all_resps():
        for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            v = r.header(h)
            if v and (h != "server" or re.search(r"\d", v)) and h + v not in hits:
                hits[h + v] = (r, f"{h}: {v}")
                for prod, ver in VERSION_RE.findall(v):
                    if (prod, ver) not in c.job.tech:
                        c.job.tech.append((prod, ver))
    if not hits:
        c.job.cover("disclosure.version", "no_issue", "No version-revealing Server/X-Powered-By headers observed.")
        return
    first = next(iter(hits.values()))[0]
    c.job.finding(check_id="disclosure.version", title="Server version disclosure", owasp="A02", severity="Low",
                  confidence="High", cwe="CWE-200", location=_path(first.url), dedupe_key="disclosure.version",
                  observation="Response headers reveal software and version details: " + "; ".join(x[1] for x in hits.values()) + ".",
                  remediation="Remove or genericize Server and X-Powered-By headers; keep software patched.",
                  evidence=[("GET", r.url, r.status, redact_text(line, 300)) for r, line in list(hits.values())[:3]])
    c.job.cover("disclosure.version", "finding", f"{len(hits)} version-revealing header value(s).")


def check_errors_and_listing(c: Ctx) -> None:
    probe_url = c.target.origin + f"/ws-notfound-{secrets.token_hex(4)}"
    try:
        c.extra.append(c.client.get(probe_url))
    except Exception as e:
        c.job.event("error", f"Not-found probe failed: {type(e).__name__}")
    err_hits, list_hits = [], []
    for r in c.all_resps():
        text = r.text[:300_000] if r.content_type.startswith("text") or "json" in r.content_type else ""
        for pat, label, sev in ERROR_PATTERNS:
            m = pat.search(text)
            if m:
                s = max(0, m.start() - 120)
                err_hits.append((r, label, sev, re.sub(r"<[^>]+>", "", text[s:m.end() + 200])))
                break
        if LISTING.search(text):
            list_hits.append(r)
    if err_hits:
        sev = "Medium" if any(h[2] == "Medium" for h in err_hits) else "Low"
        c.job.finding(check_id="errors.verbose", title="Verbose error information", owasp="A10", severity=sev, confidence="High",
                      cwe="CWE-209", location=_path(err_hits[0][0].url), dedupe_key="errors.verbose",
                      observation="Error responses expose internal details: " + "; ".join(sorted({f'{h[1]} at {_path(h[0].url)}' for h in err_hits})[:6]) + ".",
                      remediation="Return generic errors to clients and retain details in protected server logs.",
                      evidence=[("GET", h[0].url, h[0].status, h[3]) for h in err_hits[:3]])
        c.job.cover("errors.verbose", "finding", f"{len(err_hits)} response(s) with internal error details.")
    else:
        c.job.cover("errors.verbose", "no_issue", "No stack traces or internal error messages observed (including a not-found probe).")
    if list_hits:
        c.job.finding(check_id="listing.directory", title="Directory listing enabled", owasp="A02", severity="Medium", confidence="High",
                      cwe="CWE-548", location=_path(list_hits[0].url), dedupe_key="listing.directory",
                      observation="Auto-generated directory index pages were served at: " + ", ".join(_path(r.url) for r in list_hits[:6]) + ".",
                      remediation="Disable automatic directory indexes and restrict access to non-public files.",
                      evidence=[("GET", r.url, r.status, re.sub(r"<[^>]+>", " ", r.text[:400])) for r in list_hits[:3]])
        c.job.cover("listing.directory", "finding", f"{len(list_hits)} directory index page(s).")
    else:
        c.job.cover("listing.directory", "no_issue", "No directory index pages observed.")


def check_cors(c: Ctx) -> None:
    candidates = [c.root.resp.url or c.root.url] + [p.url for p in c.pages if "/api" in p.url or "json" in p.resp.content_type]
    urls = list(dict.fromkeys(candidates))[:4]
    issues, tested = [], 0
    for u in urls:
        try:
            r = c.client.get(u, headers={"Origin": CORS_PROBE_ORIGIN})
        except Exception as e:
            c.job.event("error", f"CORS probe failed for {_path(u)}: {type(e).__name__}")
            continue
        tested += 1
        acao, acac = r.header("access-control-allow-origin"), (r.header("access-control-allow-credentials") or "").lower()
        if acao == CORS_PROBE_ORIGIN or (acao == "null"):
            issues.append((r, acac == "true"))
    if not tested:
        c.job.cover("cors.policy", "failed", "CORS probes could not be completed.")
        return
    if not issues:
        c.job.cover("cors.policy", "no_issue", f"{tested} endpoint(s) did not reflect an untrusted Origin.")
        return
    cred = any(x[1] for x in issues)
    c.job.finding(check_id="cors.policy", title="CORS policy trusts arbitrary origins" + (" with credentials" if cred else ""),
                  owasp="A02", severity="High" if cred else "Medium", confidence="High", cwe="CWE-942",
                  location=_path(issues[0][0].url), dedupe_key="cors.policy",
                  observation=f"A request with Origin: {CORS_PROBE_ORIGIN} was answered with a matching Access-Control-Allow-Origin"
                              + (" and Access-Control-Allow-Credentials: true" if cred else "") + ".",
                  remediation="Allow only an explicit list of trusted origins; never reflect the Origin header, especially with credentials.",
                  evidence=[("GET", r.url, r.status, f"Request Origin: {CORS_PROBE_ORIGIN}\n" + header_excerpt(r.headers, ["access-control-allow-origin", "access-control-allow-credentials"]))
                            for r, _ in issues[:3]])
    c.job.cover("cors.policy", "finding", f"{len(issues)} endpoint(s) reflect an untrusted Origin.")


def check_transport(c: Ctx) -> None:
    t = c.target
    if t.scheme == "https":
        if t.port != 443:
            c.job.cover("transport.https", "no_issue", "Target uses HTTPS. Plain-HTTP twin not in scope (non-default port).")
            return
        try:
            r = c.client.get(origin_of("http", t.host, 80) + "/")
        except Exception:
            c.job.cover("transport.https", "no_issue", "Target uses HTTPS; plain HTTP on port 80 did not respond.")
            return
        if r.redirects or (r.status in (301, 302, 307, 308) and (r.header("location") or "").startswith("https")):
            c.job.cover("transport.https", "no_issue", "HTTPS in use; plain HTTP redirects to HTTPS.")
        else:
            c.job.finding(check_id="transport.https", title="Plain HTTP not redirected to HTTPS", owasp="A04", severity="Low",
                          confidence="High", cwe="CWE-319", location="/", dedupe_key="transport.https",
                          observation=f"http://{t.host}/ answered with status {r.status} instead of redirecting to HTTPS.",
                          remediation="Redirect all plain-HTTP requests to HTTPS and enable HSTS.",
                          evidence=[("GET", r.url, r.status, header_excerpt(r.headers, ["location", "server"]) or "(no Location header)")])
            c.job.cover("transport.https", "finding", "Plain HTTP served without redirect.")
        return
    # plain http target
    root = c.root.resp
    if any(u.startswith("https") for u in root.redirects + [root.url]):
        c.job.cover("transport.https", "no_issue", "Plain HTTP redirects to HTTPS.")
        return
    https_ok = None
    if t.port == 80:
        try:
            c.client.get(origin_of("https", t.host, 443) + "/", method="HEAD")
            https_ok = True
        except Exception:
            https_ok = False
    detail = ("HTTPS is available but plain HTTP is not redirected." if https_ok else
              "No HTTPS service answered on port 443." if https_ok is False else
              "HTTPS on other ports was not tested (outside the approved origin).")
    c.job.finding(check_id="transport.https", title="Site served over unencrypted HTTP", owasp="A04",
                  severity="Low" if https_ok else "Medium", confidence="High", cwe="CWE-319", location="/", dedupe_key="transport.https",
                  observation=f"The target {t.origin} is served over plain HTTP. {detail}",
                  remediation="Serve the application only over HTTPS, redirect HTTP to HTTPS and enable HSTS.",
                  evidence=[("GET", root.url, root.status, header_excerpt(root.headers, ["server", "location"]) or "(no relevant headers)")])
    c.job.cover("transport.https", "finding", detail)


def check_tls(job: Job, client: ScopedClient, t: Target, ip: str) -> None:
    """Runs before the first HTTP request so an untrusted certificate is recorded instead of aborting the assessment."""
    c = Ctx(job=job, client=client, target=t, root=None, pages=[])  # type: ignore[arg-type]
    if t.scheme != "https":
        c.job.cover("tls.certificate", "not_applicable", "Target is not served over HTTPS.")
        return
    c.job.checkpoint()
    c.client.check_budget()
    c.client.policy.check_ip(ip, t.port)
    c.client.requests_made += 1
    info: dict = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, t.port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=t.host) as ss:
            info = {"version": ss.version(), "cert": ss.getpeercert(), "verified": True}
    except ssl.SSLCertVerificationError as e:
        info = {"verified": False, "error": e.verify_message or str(e)}
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection((ip, t.port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=t.host) as ss:
                info["version"] = ss.version()
        except Exception:
            pass
    except (OSError, ssl.SSLError) as e:
        c.job.cover("tls.certificate", "failed", f"TLS handshake failed: {type(e).__name__}")
        return
    issues = []
    if not info.get("verified"):
        issues.append(("High", "TLS certificate not trusted", f"Certificate validation failed: {info.get('error')}."))
    cert = info.get("cert") or {}
    if cert.get("notAfter"):
        days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        if days < 30:
            issues.append(("Low", "TLS certificate expires soon", f"Certificate expires in {int(days)} day(s) ({cert['notAfter']})."))
    if info.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
        issues.append(("Medium", "Outdated TLS protocol negotiated", f"Server negotiated {info['version']}."))
    for sev, title, obs in issues:
        c.job.finding(check_id="tls.certificate", title=title, owasp="A04", severity=sev, confidence="High", cwe="CWE-295",
                      location=f"{t.host}:{t.port}", observation=obs, dedupe_key=f"tls:{title}",
                      remediation="Use a certificate from a trusted CA that matches the host name, renew before expiry, and allow only TLS 1.2+.",
                      evidence=[("TLS", f"https://{t.host}:{t.port}/", None, f"protocol={info.get('version')}; verified={info.get('verified')}; "
                                 f"notAfter={cert.get('notAfter', 'n/a')}; error={info.get('error', 'none')}")])
    c.job.cover("tls.certificate", "finding" if issues else "no_issue",
                f"Negotiated {info.get('version')}; certificate {'trusted' if info.get('verified') else 'NOT trusted'}.")
    if not info.get("verified"):
        c.client.verify_tls = False
        c.job.limitations.append("TLS certificate was not trusted; subsequent requests were made without certificate verification.")


def check_forms_and_integrity(c: Ctx) -> None:
    forms = [(p, f) for p in c.html_pages() for f in p.forms]
    pw = [(p, f) for p, f in forms if f.has_password and (p.url.startswith("http:") or f.action.startswith("http:"))]
    if pw:
        c.job.finding(check_id="forms.password_transport", title="Credentials form submitted over unencrypted HTTP", owasp="A04",
                      severity="High", confidence="High", cwe="CWE-319", location=_path(pw[0][0].url), dedupe_key="forms.password_transport",
                      observation="Password fields are served or submitted over plain HTTP on: " + ", ".join(sorted({_path(p.url) for p, _ in pw})[:6]) + ".",
                      remediation="Serve login pages and submit credentials only over HTTPS.",
                      evidence=[("GET", p.url, p.resp.status, f"<form method={f.method} action={f.action}> contains a password input") for p, f in pw[:3]])
        c.job.cover("forms.password_transport", "finding", f"{len(pw)} credential form(s) over HTTP.")
    else:
        c.job.cover("forms.password_transport", "no_issue" if any(f.has_password for _, f in forms) else "not_applicable",
                    "Credential forms use HTTPS." if any(f.has_password for _, f in forms) else "No password forms discovered.")
    post_no_token = sorted({_path(p.url) for p, f in forms if f.method == "post" and not f.has_token})
    c.job.cover("manual.csrf", "manual_review" if post_no_token else "not_applicable",
                f"POST forms without a recognizable anti-CSRF token field: {', '.join(post_no_token[:8])}. Verify server-side CSRF protection."
                if post_no_token else "No POST forms without token fields were discovered.")
    logins = sorted({_path(p.url) for p, f in forms if f.has_password})
    c.job.cover("manual.authentication", "manual_review",
                (f"Login forms at {', '.join(logins[:6])}. " if logins else "") + "Authentication, session handling and lockout require authorized manual testing; no credentials were tried.")
    uploads = sorted({_path(p.url) for p, f in forms if f.has_file})
    c.job.cover("manual.file_upload", "manual_review" if uploads else "not_applicable",
                f"File upload forms at {', '.join(uploads[:6])}; review type, size and storage controls." if uploads else "No file upload forms discovered.")
    # Subresource integrity on third-party scripts
    third = []
    for p in c.html_pages():
        for src, has_int in p.scripts:
            if src.startswith("http") and not c.client.scope.url_in_scope(src) and not has_int:
                third.append((p, src))
    if third:
        c.job.finding(check_id="integrity.sri", title="Third-party scripts without Subresource Integrity", owasp="A08", severity="Low",
                      confidence="High", cwe="CWE-353", location=_path(third[0][0].url), dedupe_key="integrity.sri",
                      observation="External scripts are loaded without an integrity attribute: " + ", ".join(sorted({s for _, s in third})[:6]) + ".",
                      remediation="Add integrity and crossorigin attributes to third-party scripts, or self-host them.",
                      evidence=[("GET", p.url, p.resp.status, f"<script src=\"{s}\"> (no integrity attribute)") for p, s in third[:3]])
        c.job.cover("integrity.sri", "finding", f"{len(third)} external script reference(s) without SRI.")
    else:
        c.job.cover("integrity.sri", "no_issue", "No external scripts without integrity attributes observed.")
