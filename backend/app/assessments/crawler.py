"""Bounded, same-scope, GET-only crawler. Records forms but never submits them."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from ..security.http_client import BudgetExceeded, Resp, ScopedClient
from ..security.scope import ScopeError, strip_fragment
from .job import Job

STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".js", ".mjs", ".map", ".woff", ".woff2",
              ".ttf", ".eot", ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".mp4", ".mp3", ".avi", ".mov", ".exe", ".dmg", ".iso")
UNSAFE_WORDS = ("logout", "log-out", "signout", "sign-out", "delete", "remove", "destroy", "unsubscribe", "reset")
TOKEN_NAMES = ("csrf", "xsrf", "token", "authenticity", "nonce", "__requestverification")


@dataclass
class Form:
    action: str
    method: str
    has_password: bool = False
    has_file: bool = False
    has_token: bool = False


@dataclass
class Page:
    url: str
    depth: int
    resp: Resp
    links: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    scripts: list[tuple[str, bool]] = field(default_factory=list)  # (absolute src, has integrity)

    @property
    def is_html(self) -> bool:
        return self.resp.content_type in ("text/html", "application/xhtml+xml")


class _Parser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base, self.links, self.forms, self.scripts = base, [], [], []
        self._form: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag in ("a", "area", "iframe", "frame") and (a.get("href") or a.get("src")):
            self.links.append(urljoin(self.base, a.get("href") or a.get("src")))
        elif tag == "form":
            self._form = Form(action=urljoin(self.base, a.get("action") or ""), method=(a.get("method") or "get").lower())
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            t, n = a.get("type", "").lower(), a.get("name", "").lower()
            if t == "password":
                self._form.has_password = True
            if t == "file":
                self._form.has_file = True
            if t == "hidden" and any(x in n for x in TOKEN_NAMES):
                self._form.has_token = True
        elif tag == "script" and a.get("src"):
            self.scripts.append((urljoin(self.base, a["src"]), "integrity" in a))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def parse_page(url: str, depth: int, resp: Resp) -> Page:
    page = Page(url=url, depth=depth, resp=resp)
    if page.is_html:
        p = _Parser(resp.url or url)
        try:
            p.feed(resp.text[:600_000])
        except Exception:  # malformed HTML is untrusted input; keep what was parsed
            pass
        page.links, page.forms, page.scripts = p.links, p.forms, p.scripts
    return page


def parse_robots(text: str) -> list[str]:
    disallow, applies = [], False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        if k.lower() == "user-agent":
            applies = v == "*"
        elif k.lower() == "disallow" and applies and v:
            disallow.append(v)
    return disallow


def label_for(url: str) -> str:
    p = urlsplit(url)
    segs = [s for s in p.path.split("/") if s]
    return (segs[-1] if segs else (p.hostname or "/"))[:40]


def crawl(job: Job, client: ScopedClient, root: Page, limits: dict, disallow: list[str],
          progress=lambda frac: None) -> list[Page]:
    pages = [root]
    seen = {strip_fragment(root.url)}
    for r in root.resp.redirects:
        seen.add(strip_fragment(r))
    queue = deque((link, 1, root.url) for link in root.links)
    skipped_robots = skipped_unsafe = 0
    while queue and len(pages) < limits["max_pages"]:
        url, depth, parent = queue.popleft()
        url = strip_fragment(url)
        if url in seen or depth > limits["max_depth"] or not client.scope.url_in_scope(url):
            continue
        seen.add(url)
        path = urlsplit(url).path or "/"
        if any(path.startswith(d) for d in disallow):
            skipped_robots += 1
            continue
        low = url.lower()
        if any(w in low for w in UNSAFE_WORDS):
            skipped_unsafe += 1
            continue
        if path.lower().endswith(STATIC_EXT):
            continue
        try:
            resp = client.get(url)
        except BudgetExceeded as e:
            job.limitations.append(f"Crawl stopped early: {e}.")
            job.event("budget", f"Crawl stopped: {e}")
            break
        except ScopeError as e:
            job.event("scope", f"Skipped {path}: {e}")
            continue
        except Exception as e:  # network errors on one page do not stop the crawl
            job.event("error", f"Request failed for {path}: {type(e).__name__}")
            continue
        page = parse_page(url, depth, resp)
        pages.append(page)
        job.node(url, label_for(url), parent, depth, resp.status, resp.content_type, "crawler")
        job.event("crawl", f"Discovered {path} ({resp.status})")
        progress(len(pages) / limits["max_pages"])
        if depth < limits["max_depth"]:
            queue.extend((link, depth + 1, url) for link in page.links)
    if skipped_robots:
        job.limitations.append(f"{skipped_robots} link(s) disallowed by robots.txt were not requested.")
    if skipped_unsafe:
        job.limitations.append(f"{skipped_unsafe} link(s) that look state-changing (logout/delete/reset…) were not requested.")
    if queue and len(pages) >= limits["max_pages"]:
        job.limitations.append(f"Inventory capped at {limits['max_pages']} pages for the selected depth.")
    return pages
