"""Scope-enforcing HTTP client used for every request CyberX PT itself sends to a target.

* GET/HEAD only (no state-changing methods), no proxies from the environment, no automatic redirects.
* Each request and each redirect hop: origin must be in scope, host re-resolved and every address
  re-validated against policy (DNS changes are re-checked), and the connected peer address verified.
* Request budget, total duration, per-request timeout, response size cap and pacing delay.
* `before_request` hook lets the worker implement pause/cancel checkpoints.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin

import httpx

from ..config import MAX_REDIRECTS, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT
from .scope import Scope, ScopeError, ScopePolicy

USER_AGENT = "CyberX-PT/3.0 (authorized assessment; non-destructive)"


class BudgetExceeded(Exception):
    pass


@dataclass
class Resp:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    redirects: list[str] = field(default_factory=list)
    blocked_redirect: str | None = None

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    def headers_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class ScopedClient:
    def __init__(self, scope: Scope, policy: ScopePolicy, limits: dict,
                 before_request: Callable[[], None] | None = None,
                 on_event: Callable[[str, str, dict], None] | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.scope, self.policy, self.limits = scope, policy, limits
        self.before_request = before_request or (lambda: None)
        self.on_event = on_event or (lambda kind, msg, data: None)
        self.requests_made = 0
        self.started = time.monotonic()
        self.verify_tls = True
        self._last = 0.0
        self._known_ips = set(scope.approved_ips)
        self._transport = transport
        self._clients: dict[bool, httpx.Client] = {}

    def _client(self) -> httpx.Client:
        c = self._clients.get(self.verify_tls)
        if c is None:
            c = httpx.Client(verify=self.verify_tls, trust_env=False, follow_redirects=False,
                             timeout=REQUEST_TIMEOUT, transport=self._transport,
                             headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            self._clients[self.verify_tls] = c
        return c

    def close(self) -> None:
        for c in self._clients.values():
            c.close()

    def remaining(self) -> int:
        return self.limits["max_requests"] - self.requests_made

    def check_budget(self) -> None:
        if self.requests_made >= self.limits["max_requests"]:
            raise BudgetExceeded(f"Request budget of {self.limits['max_requests']} reached")
        if time.monotonic() - self.started > self.limits["max_seconds"]:
            raise BudgetExceeded(f"Time budget of {self.limits['max_seconds']}s reached")

    def validate_url(self, url: str) -> None:
        if not self.scope.url_in_scope(url):
            raise ScopeError("out_of_scope", f"{url} is outside the approved scope")
        if self._transport is None:  # real network: re-resolve and re-validate (catches DNS changes)
            from urllib.parse import urlsplit
            p = urlsplit(url)
            ips = self.policy.resolve(p.hostname, p.port or (443 if p.scheme == "https" else 80))
            new = set(ips) - self._known_ips
            if new:
                self._known_ips |= new
                self.on_event("scope", f"DNS change observed for {p.hostname}; new addresses re-validated", {"ips": sorted(new)})

    def get(self, url: str, headers: dict | None = None, method: str = "GET") -> Resp:
        if method not in ("GET", "HEAD"):
            raise ValueError("Only GET and HEAD requests are permitted")
        chain: list[str] = []
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            r = self._one(current, headers, method)
            r.redirects = chain
            loc = r.header("location")
            if r.status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(current, loc)
                if not self.scope.url_in_scope(nxt):
                    r.blocked_redirect = nxt
                    self.on_event("scope", f"Out-of-scope redirect not followed: {current} → {nxt}", {})
                    return r
                if hop == MAX_REDIRECTS:
                    return r
                chain.append(current)
                current = nxt
                continue
            return r
        return r  # pragma: no cover

    def _one(self, url: str, headers: dict | None, method: str) -> Resp:
        self.before_request()
        self.check_budget()
        self.validate_url(url)
        wait = self.limits.get("delay", 0.15) - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self.requests_made += 1
        self._last = time.monotonic()
        with self._client().stream(method, url, headers=headers or {}) as resp:
            if self._transport is None:
                stream = resp.extensions.get("network_stream")
                peer = stream.get_extra_info("server_addr") if stream is not None else None
                if peer:
                    self.policy.check_ip(peer[0], peer[1])
            body = bytearray()
            truncated = False
            for chunk in resp.iter_bytes():
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    truncated = True
                    del body[MAX_RESPONSE_BYTES:]
                    break
            return Resp(url=str(resp.url), status=resp.status_code, headers=list(resp.headers.multi_items()),
                        body=bytes(body), truncated=truncated)
