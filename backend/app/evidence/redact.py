"""Redaction of secrets/session material before anything is stored, logged or exported."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token"}
SENSITIVE_PARAM = re.compile(r"(token|key|secret|pass|pwd|auth|session|sid|code|sig|jwt|bearer)", re.I)
_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[a-z0-9\-._~+/]+=*"), r"\1<redacted>"),
    (re.compile(r"eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{4,}"), "<redacted-jwt>"),
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|token)\s*[=:]\s*)[^\s&\"'<>]+"), r"\1<redacted>"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<redacted-email>"),
]


def redact_text(s: str, limit: int = 600) -> str:
    s = s or ""
    for pat, rep in _PATTERNS:
        s = pat.sub(rep, s)
    s = "".join(c if c in "\n\t" or 32 <= ord(c) else "?" for c in s)
    return s if len(s) <= limit else s[:limit] + "…[truncated]"


def redact_url(url: str) -> str:
    try:
        p = urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    q = urlencode([(k, "<redacted>" if SENSITIVE_PARAM.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)])
    netloc = p.hostname or ""
    if p.port:
        netloc += f":{p.port}"
    return urlunsplit((p.scheme, netloc, p.path, q, ""))


def redact_set_cookie(value: str) -> str:
    """Keep cookie name and attributes, drop the value."""
    first, _, rest = value.partition(";")
    name = first.split("=", 1)[0].strip()
    return f"{name}=<redacted>" + (";" + rest if rest else "")


def header_excerpt(headers: list[tuple[str, str]], names: list[str] | None = None) -> str:
    out = []
    for k, v in headers:
        lk = k.lower()
        if names is not None and lk not in names:
            continue
        if lk in SENSITIVE_HEADERS:
            v = "<redacted>"
        elif lk == "set-cookie":
            v = redact_set_cookie(v)
        out.append(f"{k}: {redact_text(v, 300)}")
    return "\n".join(out)
