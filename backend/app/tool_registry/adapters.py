"""Reviewed adapter boundary for external tools.

Each adapter builds a fixed argument list (no shell, no interpolation into a command string) that is
restricted to the approved scope, then parses the tool's output into normalized, attributed records.
Higher-risk tools are never executed automatically:
* SQLMap: analyst-controlled lab validation only — no adapter executes it.
* Semgrep: needs user-supplied source — not applicable to URL-only assessments.
* Docker: environment capability, not a scanner.
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

from ..evidence.redact import redact_text

WORDLIST = pathlib.Path(__file__).parent / "wordlists" / "common-small.txt"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAX_OUTPUT = 5_000_000


class ToolCancelled(Exception):
    pass


@dataclass
class ToolResult:
    findings: list[dict] = field(default_factory=list)   # normalized finding dicts
    paths: list[dict] = field(default_factory=list)      # discovered content: {url, status}
    tech: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    timed_out: bool = False


def run_process(args: list[str], timeout: float, cancelled: Callable[[], bool]) -> tuple[int, str, str, bool]:
    """Run a fixed argv with timeout and cooperative cancellation. Returns (rc, stdout, stderr, timed_out)."""
    if args[0].lower().endswith((".cmd", ".bat")):
        # Windows routes batch wrappers through cmd.exe argument parsing; refuse any metacharacter.
        bad = [a for a in args[1:] if re.search(r"[&|<>^%!\"`\r\n()]", a)]
        if bad:
            raise ValueError("Refusing to pass shell metacharacters to a batch-file wrapper")
    win = sys.platform == "win32"
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, shell=False,
                            creationflags=(_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if win else 0,
                            start_new_session=not win)
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=0.5)
            return proc.returncode, out[:MAX_OUTPUT].decode("utf-8", "replace"), err[:MAX_OUTPUT].decode("utf-8", "replace"), False
        except subprocess.TimeoutExpired:
            if cancelled():
                _kill_tree(proc)
                raise ToolCancelled()
            if time.monotonic() > deadline:
                out, err = _kill_tree(proc)
                return -9, out[:MAX_OUTPUT].decode("utf-8", "replace"), err[:MAX_OUTPUT].decode("utf-8", "replace"), True


def _kill_tree(proc: subprocess.Popen) -> tuple[bytes, bytes]:
    """Kill the process and all descendants (wrappers such as .cmd → bash spawn grandchildren that would
    otherwise keep the pipes open and hang the worker)."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=_NO_WINDOW, timeout=15)
    else:
        import os
        import signal
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    proc.kill()
    try:
        out, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:  # a descendant still holds the pipes: abandon them rather than hang
        for f in (proc.stdout, proc.stderr):
            try:
                f.close()
            except Exception:
                pass
        out, err = b"", b""
    return out or b"", err or b""


SEV = {"info": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}


def owasp_for_tags(tags: list[str]) -> str:
    t = {x.lower() for x in tags}
    if t & {"sqli", "xss", "injection", "rce", "lfi", "ssti", "cmdi", "xxe"}:
        return "A05"
    if t & {"cve", "vuln", "outdated", "eol"}:
        return "A03"
    if t & {"ssl", "tls", "crypto"}:
        return "A04"
    if t & {"auth", "login", "default-login", "jwt"}:
        return "A07"
    if t & {"idor", "acl", "unauth", "access-control"}:
        return "A01"
    return "A02"


# ---------------------------------------------------------------- Nmap
class NmapAdapter:
    name = "Nmap"

    def args(self, binary: str, ip: str, port: int, seconds: int) -> list[str]:
        # Exactly one approved address and one approved web port. No host discovery, no port ranges, no scripts.
        return [binary, "-Pn", "-n", "-sV", "--version-light", "-p", str(int(port)), "--max-retries", "1",
                "--host-timeout", f"{int(seconds)}s", "-oX", "-", ip]

    def parse(self, out: str) -> ToolResult:
        r = ToolResult()
        try:
            root = ET.fromstring(out[out.find("<?xml"):] if "<?xml" in out else out)
        except ET.ParseError:
            r.notes.append("Nmap output could not be parsed")
            return r
        for port in root.iter("port"):
            state = port.find("state")
            svc = port.find("service")
            st = state.get("state") if state is not None else "unknown"
            name = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            r.notes.append(f"Port {port.get('portid')}/{port.get('protocol')} {st}: {name} {product} {version}".strip())
            if product and version:
                r.tech.append((product, version))
        return r


# ---------------------------------------------------------------- Nuclei
class NucleiAdapter:
    name = "Nuclei"
    INCLUDE_TAGS = "misconfig,exposure,cors,ssl,tech,headers"
    EXCLUDE_TAGS = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,oast,rce,sqli,xss,lfi,ssrf,ssti,cmdi,xxe"

    def args(self, binary: str, url: str, seconds: int, template_list: str | None = None) -> list[str]:
        sel = ["-t", template_list] if template_list else []
        return [binary, "-u", url, "-jsonl", "-silent", "-nc", "-duc", "-ni", "-no-stdin", "-or", *sel,
                "-pt", "http,ssl", "-tags", self.INCLUDE_TAGS, "-etags", self.EXCLUDE_TAGS,
                "-severity", "info,low,medium,high,critical", "-rl", "20", "-c", "10", "-timeout", "10",
                "-retries", "0", "-mhe", "15"]

    _UNSAFE_METHOD = re.compile(r"^\s*-?\s*method:\s*[\"']?(?!GET\b|HEAD\b)[A-Za-z]+", re.M)
    _RAW_LINE = re.compile(r"^\s*([A-Z]{3,9}) (?:/|\{\{)", re.M)
    _FORBIDDEN = re.compile(r"^\s*(payloads|fuzzing|code|javascript|headless|flow):|interactsh|\{\{BaseURL\}\}/\{\{randstr", re.M)
    _cache: dict = {}

    def safe_template_list(self, templates_dir: pathlib.Path) -> tuple[str | None, int, int]:
        """Vet templates statically: keep only those whose every request is GET/HEAD and that use no payload lists,
        fuzzing, OAST, code/javascript/headless execution. Tag filters still apply on top. Returns (list file, kept, rejected)."""
        roots = [templates_dir / "http", templates_dir / "ssl"]
        if not any(r.is_dir() for r in roots):
            return None, 0, 0
        key = (str(templates_dir), max((r.stat().st_mtime for r in roots if r.is_dir()), default=0))
        if key in self._cache:
            return self._cache[key]
        include = set(self.INCLUDE_TAGS.split(","))
        exclude = set(self.EXCLUDE_TAGS.split(","))
        kept, rejected = [], 0
        for root in roots:
            for f in (root.rglob("*.yaml") if root.is_dir() else []):
                try:
                    text = f.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                m = re.search(r"^\s*tags:\s*(.+)$", text, re.M)
                tags = {t.strip().lower() for t in (m.group(1) if m else "").split(",")}
                if not tags & include:
                    continue
                if (tags & exclude or self._UNSAFE_METHOD.search(text) or self._FORBIDDEN.search(text)
                        or any(meth not in ("GET", "HEAD") for meth in self._RAW_LINE.findall(text))):
                    rejected += 1
                    continue
                kept.append(str(f))
        listfile = tmpfile(".txt")
        pathlib.Path(listfile).write_text("\n".join(kept), encoding="utf-8")
        self._cache[key] = (listfile, len(kept), rejected)
        return self._cache[key]

    def parse(self, out: str, in_scope: Callable[[str], bool]) -> ToolResult:
        r = ToolResult()
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = d.get("info") or {}
            tags = info.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",")]
            matched = str(d.get("matched-at") or d.get("host") or "")
            if matched.startswith("http") and not in_scope(matched):
                r.notes.append(f"Discarded out-of-scope Nuclei result for {redact_text(matched, 200)}")
                continue
            sev = SEV.get(str(info.get("severity", "info")).lower(), "Info")
            tid = str(d.get("template-id", "unknown"))
            name = str(info.get("name") or tid)
            if sev == "Info" and ("tech" in tags or "detect" in tags):
                label = d.get("matcher-name") or name
                r.notes.append(f"Technology detected by Nuclei: {redact_text(str(label), 120)}")
                continue
            cls = info.get("classification") or {}
            cwe = cls.get("cwe-id")
            if isinstance(cwe, list):
                cwe = ", ".join(str(x).upper() for x in cwe[:3])
            extracted = d.get("extracted-results") or []
            obs = f"Nuclei template '{tid}' matched at {matched}"
            if d.get("matcher-name"):
                obs += f" (matcher: {d['matcher-name']})"
            if extracted:
                obs += f". Extracted: {', '.join(str(x) for x in extracted[:5])}"
            path = urlsplit(matched).path or "/" if matched.startswith("http") else matched
            r.findings.append({
                "check_id": f"nuclei.{tid}", "title": name, "owasp": owasp_for_tags(tags), "severity": sev,
                "confidence": "Medium", "status": "candidate", "location": path or "/",
                "observation": redact_text(obs, 800),
                "remediation": redact_text(str(info.get("remediation") or "Review the matched template and the affected resource; apply the vendor or configuration fix."), 800),
                "cwe": str(cwe) if cwe else None,
                "evidence": [("GET", matched, None, redact_text(f"template={tid}; tags={','.join(tags)}; type={d.get('type','')}", 400))],
                "dedupe_key": f"nuclei:{tid}:{path}",
            })
        return r


# ---------------------------------------------------------------- FFUF
class FfufAdapter:
    name = "FFUF"

    def args(self, binary: str, origin: str, seconds: int, outfile: str) -> list[str]:
        # Single approved origin, small bundled wordlist, 2 threads at 10 req/s, no redirect following.
        return [binary, "-u", origin.rstrip("/") + "/FUZZ", "-w", str(WORDLIST), "-mc", "200,204,301,302,307,401,403",
                "-ac", "-t", "2", "-rate", "10", "-timeout", "10", "-maxtime", str(int(seconds)),
                "-H", "User-Agent: CyberX-PT/3.0 (authorized assessment; content discovery)",
                "-of", "json", "-o", outfile, "-s", "-noninteractive"]

    def parse(self, data: str, in_scope: Callable[[str], bool]) -> ToolResult:
        r = ToolResult()
        try:
            d = json.loads(data) if data.strip() else {"results": []}
        except json.JSONDecodeError:
            r.notes.append("FFUF output could not be parsed")
            return r
        for item in d.get("results") or []:
            url = str(item.get("url", ""))
            if not in_scope(url):
                continue
            r.paths.append({"url": url, "status": int(item.get("status", 0)), "length": int(item.get("length", 0))})
        return r


# ---------------------------------------------------------------- SearchSploit
class SearchSploitAdapter:
    name = "SearchSploit"

    def args(self, binary: str, product: str, version: str) -> list[str]:
        term = re.sub(r"[^\w .\-]", "", f"{product} {version}")[:80]
        return [binary, "--json", "--disable-colour", *term.split()]

    def parse(self, out: str, product: str, version: str) -> ToolResult:
        r = ToolResult()
        try:
            d = json.loads(out[out.find("{"):]) if "{" in out else {}
        except json.JSONDecodeError:
            r.notes.append("SearchSploit output could not be parsed")
            return r
        refs = [f"EDB-{x.get('EDB-ID')}: {x.get('Title')}" for x in (d.get("RESULTS_EXPLOIT") or [])[:10]]
        if refs:
            r.findings.append({
                "check_id": "searchsploit.reference", "title": f"Exploit-DB references for {product} {version}",
                "owasp": "A03", "severity": "Info", "confidence": "Low", "status": "candidate", "location": "/",
                "observation": redact_text(f"Version-string match only; not validated against the target. Local Exploit-DB metadata lists {len(refs)} reference(s). No exploit was executed.", 600),
                "remediation": "Confirm the deployed version and patch level; upgrade to a supported release if affected.",
                "cwe": "CWE-1104", "evidence": [("LOOKUP", f"searchsploit:{product} {version}", None, redact_text("\n".join(refs), 1200))],
                "dedupe_key": f"searchsploit:{product}:{version}",
            })
        return r


def tmpfile(suffix: str) -> str:
    f = tempfile.NamedTemporaryFile(prefix="ws-", suffix=suffix, delete=False)
    f.close()
    return f.name
