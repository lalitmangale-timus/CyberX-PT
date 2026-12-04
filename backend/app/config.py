"""Runtime configuration from environment variables (see .env.example). No secrets are hardcoded."""
from __future__ import annotations

import ipaddress
import os
import pathlib
from dataclasses import dataclass, field

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: os.environ.get("WS_DB_PATH", str(ROOT / "data" / "websentinel.db")))
    host: str = field(default_factory=lambda: os.environ.get("WS_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("WS_PORT", "8765")))
    api_token: str = field(default_factory=lambda: os.environ.get("WS_API_TOKEN", ""))
    # Extra Host header values accepted (anti DNS-rebinding). Loopback names are always accepted.
    allowed_hosts: list[str] = field(default_factory=lambda: _list("WS_ALLOWED_HOSTS"))
    # Separate local lab policy: private/loopback CIDRs that may be assessed (e.g. 127.0.0.1/32).
    lab_networks: list[ipaddress._BaseNetwork] = field(
        default_factory=lambda: [ipaddress.ip_network(x, strict=False) for x in _list("WS_LAB_NETWORKS")]
    )
    # Optional allowlist of target hostnames (exact or *.suffix). Empty = any public host with recorded authorization.
    target_allowlist: list[str] = field(default_factory=lambda: _list("WS_TARGET_ALLOWLIST"))
    # Extra directories searched for tool binaries (PATH is always searched).
    tool_dirs: list[str] = field(default_factory=lambda: _list("WS_TOOL_DIRS"))
    # Use mock tool adapters (UI integration tests / offline demos). Never mixed with real execution.
    mock_tools: bool = field(default_factory=lambda: os.environ.get("WS_MOCK_TOOLS", "") == "1")
    frontend_dir: str = field(default_factory=lambda: str(ROOT / "frontend"))
    authorization_hours: int = field(default_factory=lambda: int(os.environ.get("WS_AUTH_EXPIRY_HOURS", "24")))


# Conservative per-depth budgets. Depth changes inventory coverage only, never scope or authorization.
DEPTH_LIMITS = {
    "Quick": {"max_pages": 10, "max_depth": 1, "max_requests": 80, "max_seconds": 240, "delay": 0.15, "tool_seconds": 120},
    "Standard": {"max_pages": 30, "max_depth": 2, "max_requests": 220, "max_seconds": 720, "delay": 0.15, "tool_seconds": 300},
    "Deep": {"max_pages": 80, "max_depth": 3, "max_requests": 500, "max_seconds": 1500, "delay": 0.2, "tool_seconds": 600},
}
REQUEST_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 1_000_000
MAX_REDIRECTS = 5

settings = Settings()
