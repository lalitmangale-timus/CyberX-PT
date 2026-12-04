"""Seven approved external tools: definitions, local availability detection and preferences.

Detection only runs a fixed version command (list args, no shell, short timeout). It never installs,
updates or launches assessment jobs. Presence of a binary is not evidence that a scan ran.
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass

from ..db import Database, now


@dataclass(frozen=True)
class ToolDef:
    name: str
    binary: str
    description: str
    classification: str
    role: str  # runnable | analyst_only | reference | source_required | environment
    version_args: tuple[str, ...] | None
    version_re: str | None


TOOLS: list[ToolDef] = [
    ToolDef("Nmap", "nmap", "Web port and service discovery", "Web discovery", "runnable", ("--version",), r"Nmap version ([\w.]+)"),
    ToolDef("Nuclei", "nuclei", "Template-based vulnerability checks", "Web assessment", "runnable", ("-version",), r"Engine Version:\s*(v?[\w.]+)"),
    ToolDef("SQLMap", "sqlmap", "SQL injection assessment and validation", "Web assessment", "analyst_only", ("--version",), r"([0-9][\w.#]*)"),
    ToolDef("FFUF", "ffuf", "Content and directory discovery", "Web discovery", "runnable", ("-V",), r"version:\s*([\w.\-]+)"),
    ToolDef("SearchSploit", "searchsploit", "Local Exploit-DB reference lookup", "Reference only", "reference", None, None),
    ToolDef("Semgrep", "semgrep", "Static source code analysis (SAST)", "Requires source code", "source_required", ("--version",), r"([0-9][\w.]*)"),
    ToolDef("Docker", "docker", "Isolated testing and DVWA benchmarking", "Infrastructure", "environment", ("version", "--format", "{{.Client.Version}}"), r"([0-9][\w.]*)"),
]
TOOL_NAMES = [t.name for t in TOOLS]
DEFAULT_ENABLED = {t.name: t.name != "Semgrep" for t in TOOLS}  # mockup defaults: all except Semgrep
RECHECK_SECONDS = 300
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def tool_def(name: str) -> ToolDef:
    return next(t for t in TOOLS if t.name == name)


def nuclei_templates_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("WS_NUCLEI_TEMPLATES", str(pathlib.Path.home() / "nuclei-templates")))


def _run_fixed(args: list[str], timeout: float = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, shell=False,
                           stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW, errors="replace")
        return p.returncode, (p.stdout or "") + "\n" + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    except OSError as e:
        return -1, str(e)


class ToolRegistry:
    def __init__(self, db: Database, extra_dirs: list[str] | None = None, mock: bool = False):
        self.db, self.extra_dirs, self.mock = db, extra_dirs or [], mock
        self._lock = threading.Lock()

    # ---------------- detection
    def which(self, binary: str) -> str | None:
        found = shutil.which(binary)
        if found:
            return found
        for d in self.extra_dirs:
            p = shutil.which(binary, path=d)
            if p:
                return p
        return None

    def detect_one(self, t: ToolDef) -> dict:
        if self.mock:
            return {"installed": True, "path": "(mock adapter)", "version": "mock", "detail": "Mock adapter — no real tool is executed"}
        path = self.which(t.binary)
        if not path:
            return {"installed": False, "path": None, "version": None, "detail": f"'{t.binary}' not found on PATH"}
        version, detail = None, "Installed"
        if t.version_args:
            rc, out = _run_fixed([path, *t.version_args])
            m = re.search(t.version_re, out) if t.version_re else None
            version = m.group(1) if m else None
            if version is None:
                detail = "Installed (version check failed)"
        if t.name == "Docker":
            rc, out = _run_fixed([path, "info", "--format", "{{.ServerVersion}}"], timeout=15)
            detail = "Docker daemon reachable" if rc == 0 and out.strip() else "Docker client found; daemon not reachable"
        if t.name == "Nuclei":
            detail = "Templates found" if nuclei_templates_dir().is_dir() else "No local templates (nuclei-templates not found)"
        return {"installed": True, "path": path, "version": version, "detail": detail}

    def refresh(self, force: bool = False) -> None:
        with self._lock:
            rows = {r["tool"]: r for r in self.db.q("SELECT * FROM tool_status")}
            from datetime import datetime, timezone
            for t in TOOLS:
                r = rows.get(t.name)
                if r and not force:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(r["checked_at"])).total_seconds()
                    if age < RECHECK_SECONDS:
                        continue
                d = self.detect_one(t)
                self.db.x(
                    "INSERT INTO tool_status(tool, installed, path, version, detail, checked_at) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(tool) DO UPDATE SET installed=excluded.installed, path=excluded.path, "
                    "version=excluded.version, detail=excluded.detail, checked_at=excluded.checked_at",
                    (t.name, int(d["installed"]), d["path"], d["version"], d["detail"], now()),
                )

    # ---------------- preferences
    def preferences(self) -> dict[str, bool]:
        prefs = dict(DEFAULT_ENABLED)
        for r in self.db.q("SELECT tool, enabled FROM tool_prefs"):
            if r["tool"] in prefs:
                prefs[r["tool"]] = bool(r["enabled"])
        return prefs

    def set_preferences(self, changes: dict[str, bool]) -> None:
        for name, val in changes.items():
            if name not in TOOL_NAMES:
                raise KeyError(name)
            self.db.x("INSERT INTO tool_prefs(tool, enabled) VALUES(?,?) ON CONFLICT(tool) DO UPDATE SET enabled=excluded.enabled",
                      (name, int(bool(val))))

    def reset_preferences(self) -> None:
        self.db.x("DELETE FROM tool_prefs")

    # ---------------- combined view
    def inventory(self) -> tuple[list[dict], str | None]:
        prefs = self.preferences()
        status = {r["tool"]: r for r in self.db.q("SELECT * FROM tool_status")}
        out, checked = [], None
        for t in TOOLS:
            s = status.get(t.name)
            installed = bool(s["installed"]) if s else None
            item = {
                "name": t.name, "description": t.description, "classification": t.classification, "role": t.role,
                "enabled": prefs[t.name], "installed": installed,
                "version": s["version"] if s else None, "detail": s["detail"] if s else "Not checked yet",
                "checked_at": s["checked_at"] if s else None,
            }
            item["ready_label"], item["eligible"] = readiness(item)
            out.append(item)
            if s and (checked is None or s["checked_at"] > checked):
                checked = s["checked_at"]
        return out, checked


def readiness(item: dict) -> tuple[str, bool]:
    """Pre-run eligibility label for a URL-only assessment."""
    if not item["enabled"]:
        return "Disabled", False
    if item["installed"] is None:
        return "Checking…", False
    if not item["installed"]:
        return "Not installed", False
    role = item["role"]
    if role == "source_required":
        return "Source required", False
    if role == "environment":
        return "Environment only", False
    if role == "analyst_only":
        return "Analyst only", False
    if item["name"] == "Nuclei" and "No local templates" in (item["detail"] or ""):
        return "No templates", False
    return "Ready", True
