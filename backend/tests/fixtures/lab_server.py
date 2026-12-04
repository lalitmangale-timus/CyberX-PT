"""Deliberately misconfigured local lab web app (127.0.0.1 only) used as the controlled test target.

Every request is recorded so tests can prove scope/safety rules (GET/HEAD only, robots respected,
state-changing links never requested, out-of-scope redirects never followed).
Run standalone:  python -m tests.fixtures.lab_server 8081
"""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAV = ('<a href="/login">Login</a> <a href="/about">About</a> <a href="/api/data">API</a> <a href="/files/">Files</a> '
       '<a href="/upload">Upload</a> <a href="/logout">Logout</a> <a href="/account/delete">Delete account</a> '
       '<a href="/private/secret">Private</a> <a href="/redirect-out">Partner</a> <a href="https://other.example.org/">Elsewhere</a> '
       '<a href="/slow/1">Archive</a>')


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabHTTPd/1.2.3"
    sys_version = ""
    log: list[tuple[str, str, dict]] = []
    slow_delay = 0.0

    def log_message(self, *a):  # keep test output quiet
        pass

    def _send(self, status: int, body: str | bytes, ctype="text/html; charset=utf-8", headers: dict | None = None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            for vv in (v if isinstance(v, list) else [v]):
                self.send_header(k, vv)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        LabHandler.log.append((self.command, self.path, dict(self.headers)))
        self._send(405, "no")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = do_PROPFIND = do_MKCOL = do_MOVE = do_COPY = do_LOCK = do_POST

    def do_GET(self):
        LabHandler.log.append((self.command, self.path, dict(self.headers)))
        p = self.path.split("?")[0]
        if p == "/":
            self._send(200, f"<html><head><title>Lab</title><script src=\"https://cdn.example.org/lib.js\"></script>"
                            f"<script src=\"/static/app.js\"></script></head><body><h1>Lab app</h1>{NAV}</body></html>",
                       headers={"Set-Cookie": ["sessionid=s3cr3t-value; Path=/", "theme=light; Path=/; HttpOnly; SameSite=Lax"],
                                "X-Powered-By": "PHP/7.4.3"})
        elif p == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /private\n", "text/plain")
        elif p == "/login":
            self._send(200, '<html><body><form method="post" action="/login"><input name="user"><input type="password" name="pw">'
                            '<button>Sign in</button></form><a href="/">Home</a></body></html>')
        elif p == "/about":
            self._send(200, '<html><body>About <a href="/api/error">status</a></body></html>',
                       headers={"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
                                "Referrer-Policy": "no-referrer"})
        elif p == "/api/data":
            origin = self.headers.get("Origin")
            h = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if origin else {}
            self._send(200, json.dumps({"items": [1, 2, 3]}), "application/json", h)
        elif p == "/api/error":
            self._send(500, "<pre>Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 42, in status\n"
                            "KeyError: 'db_password'\n</pre>")
        elif p == "/files/":
            self._send(200, "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>"
                            '<a href="report.txt">report.txt</a></body></html>')
        elif p == "/files/report.txt":
            self._send(200, "quarterly report", "text/plain")
        elif p == "/upload":
            self._send(200, '<html><body><form method="post" enctype="multipart/form-data" action="/upload">'
                            '<input type="file" name="f"><input type="hidden" name="csrf_token" value="x"></form></body></html>')
        elif p == "/redirect-out":
            self._send(302, "", headers={"Location": "http://evil.example.net/landing"})
        elif p == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
        elif p.startswith("/slow/"):
            time.sleep(LabHandler.slow_delay)
            n = int(p.rsplit("/", 1)[-1] or 0)
            links = "".join(f'<a href="/slow/{n * 3 + i}">p{n * 3 + i}</a>' for i in (1, 2, 3))
            self._send(200, f"<html><body>Archive page {n} {links}</body></html>")
        else:
            self._send(404, "<html><body>Not found</body></html>")


def start(port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    threading.Thread(target=srv.serve_forever, daemon=True, name="lab-server").start()
    return srv, srv.server_address[1]


if __name__ == "__main__":
    s, port = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8081)
    print(f"Lab server on http://127.0.0.1:{port}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        s.shutdown()


def start_tls(cert_file: str, key_file: str) -> tuple[ThreadingHTTPServer, int]:
    """Same lab app over HTTPS with a self-signed certificate (untrusted by design)."""
    import ssl
    srv = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True, name="lab-server-tls").start()
    return srv, srv.server_address[1]
