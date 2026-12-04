"""OWASP taxonomy (explicit version) and the CyberX PT check catalog used for coverage reporting."""
from __future__ import annotations

OWASP_VERSION = "OWASP Top 10:2025"
CATEGORIES = [
    ("A01", "Broken Access Control", "Access control"),
    ("A02", "Security Misconfiguration", "Misconfiguration"),
    ("A03", "Software Supply Chain Failures", "Supply chain"),
    ("A04", "Cryptographic Failures", "Cryptography"),
    ("A05", "Injection", "Injection"),
    ("A06", "Insecure Design", "Insecure design"),
    ("A07", "Authentication Failures", "Authentication"),
    ("A08", "Software or Data Integrity Failures", "Integrity"),
    ("A09", "Security Logging and Alerting Failures", "Logging & alerting"),
    ("A10", "Mishandling of Exceptional Conditions", "Exceptional conditions"),
]
SHORT = {c[0]: c[2] for c in CATEGORIES}


def category_label(code: str) -> str:
    return f"{code} · {SHORT.get(code, 'Other')}"


# check_id -> (name, owasp, method)   method: automated | tool | manual
CHECKS: dict[str, tuple[str, str, str]] = {
    "transport.https": ("HTTPS availability and redirect", "A04", "automated"),
    "tls.certificate": ("TLS certificate and protocol", "A04", "automated"),
    "headers.csp": ("Content Security Policy header", "A02", "automated"),
    "headers.framing": ("Anti-framing protection", "A02", "automated"),
    "headers.hsts": ("HTTP Strict Transport Security", "A04", "automated"),
    "headers.nosniff": ("X-Content-Type-Options header", "A02", "automated"),
    "headers.referrer": ("Referrer-Policy header", "A02", "automated"),
    "cookies.attributes": ("Cookie security attributes", "A07", "automated"),
    "disclosure.version": ("Server version disclosure", "A02", "automated"),
    "errors.verbose": ("Verbose error information", "A10", "automated"),
    "listing.directory": ("Directory listing", "A02", "automated"),
    "cors.policy": ("CORS origin policy", "A02", "automated"),
    "forms.password_transport": ("Credential form transport", "A04", "automated"),
    "integrity.sri": ("Third-party script integrity (SRI)", "A08", "automated"),
    "content.sensitive_files": ("Sensitive file exposure (FFUF discovery + verification)", "A02", "tool"),
    "tool.nmap": ("Web service discovery (Nmap)", "A02", "tool"),
    "tool.nuclei": ("Template-based checks (Nuclei)", "A02", "tool"),
    "tool.searchsploit": ("Exploit-DB reference lookup (SearchSploit)", "A03", "tool"),
    "tool.sqlmap": ("SQL injection validation (SQLMap)", "A05", "manual"),
    "tool.semgrep": ("Static code analysis (Semgrep)", "A05", "tool"),
    "injection.active": ("Injection testing", "A05", "manual"),
    "manual.csrf": ("CSRF protection on state-changing forms", "A01", "manual"),
    "manual.access_control": ("Authorization and access control", "A01", "manual"),
    "manual.authentication": ("Authentication and session management", "A07", "manual"),
    "manual.file_upload": ("File upload handling", "A06", "manual"),
    "manual.business_logic": ("Business logic", "A06", "manual"),
    "logging.alerting": ("Security logging and alerting", "A09", "manual"),
}

STATIC_LIMITATIONS = [
    "URL-only, unauthenticated assessment: complete OWASP coverage, source-level weaknesses and business-logic correctness cannot be established.",
    "Only GET/HEAD requests were sent. Forms were not submitted and no injection or exploit payloads were sent.",
    "'No issue observed' means the check ran on the sampled responses without detecting the issue. It is not a pass.",
    "Tool results (Nuclei, SearchSploit) are candidates until confirmed by an analyst.",
]


def owasp_rollup(coverage: list[dict]) -> list[dict]:
    out = []
    for code, name, _ in CATEGORIES:
        rows = [c for c in coverage if c["owasp"] == code]
        ran = [c for c in rows if c["result"] in ("no_issue", "finding")]
        manual = [c for c in rows if c["result"] == "manual_review"]
        if ran and manual:
            label = "Automated checks (partial) · manual review required"
        elif ran:
            label = "Automated checks (partial)"
        elif manual:
            label = "Manual review required"
        else:
            label = "Not tested"
        out.append({"id": code, "name": name, "coverage": label})
    return out
