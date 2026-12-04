"""Target normalization and server-side scope policy.

Rules:
* Only http/https URLs, domains or IP-based web services; no embedded credentials.
* Every resolved address must be publicly routable, unless it is inside an explicitly configured
  local lab network (WS_LAB_NETWORKS). Cloud metadata / link-local addresses are always blocked.
* Scope is the exact origin of the target (plus the http/https twin on default ports of the same host).
  An IP is never permission to scan a network.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16",      # link-local incl. cloud metadata 169.254.169.254
    "fe80::/10",           # IPv6 link-local
    "fd00:ec2::254/128",   # AWS IPv6 metadata
    "0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32",
)]
METADATA_HOSTNAMES = {"metadata.google.internal", "metadata", "instance-data", "instance-data.ec2.internal"}
_HOST_RE = re.compile(r"^[a-z0-9.\-]+$")


class ScopeError(ValueError):
    """Target rejected by validation or policy. `code` is a stable machine-readable reason."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str          # lowercase, IDNA-encoded; IPv6 without brackets
    port: int
    path: str
    is_ip: bool

    @property
    def origin(self) -> str:
        return origin_of(self.scheme, self.host, self.port)

    @property
    def url(self) -> str:
        return self.origin + self.path


def origin_of(scheme: str, host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host else host
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    return f"{scheme}://{h}" if default else f"{scheme}://{h}:{port}"


def normalize_target(raw: str) -> Target:
    if not isinstance(raw, str):
        raise ScopeError("invalid_target", "Target must be text.")
    t = raw.strip()
    if not t or len(t) > 2048:
        raise ScopeError("invalid_target", "Enter a website URL, domain or IP.")
    if re.search(r"\s", t) or any(ord(c) < 32 for c in t):
        raise ScopeError("invalid_target", "Target must not contain whitespace or control characters.")
    if "://" not in t:
        t = "https://" + t
    try:
        parts = urlsplit(t)
        port = parts.port
    except ValueError:
        raise ScopeError("invalid_target", "Enter a valid web URL, domain or IP.")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ScopeError("unsupported_protocol", "Only http:// and https:// targets are supported.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ScopeError("credentials_in_url", "Credentials embedded in the URL are not accepted.")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ScopeError("invalid_target", "The target has no host name.")
    is_ip = True
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        is_ip = False
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ScopeError("invalid_target", "Invalid host name.")
        if not _HOST_RE.match(host) or ".." in host or host.startswith("-") or len(host) > 253:
            raise ScopeError("invalid_target", "Invalid host name.")
    port = port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    return Target(scheme=scheme, host=host, port=port, path=path, is_ip=is_ip)


@dataclass
class ScopePolicy:
    lab_networks: list = field(default_factory=list)
    target_allowlist: list[str] = field(default_factory=list)
    self_port: int | None = None  # the CyberX PT server's own port (never assessed on loopback)

    def check_ip(self, ip_str: str, port: int | None = None) -> None:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        for net in ALWAYS_BLOCKED:
            if ip.version == net.version and ip in net:
                raise ScopeError("blocked_address", f"Address {ip} is a reserved or metadata address and is always blocked.")
        in_lab = any(ip.version == n.version and ip in n for n in self.lab_networks)
        if ip.is_loopback and port is not None and port == self.self_port:
            raise ScopeError("blocked_address", "CyberX PT will not assess its own server.")
        if not ip.is_global and not in_lab:
            raise ScopeError(
                "private_address",
                f"Address {ip} is private, loopback or reserved. Add it to the local lab policy (WS_LAB_NETWORKS) to assess a lab target.",
            )

    def check_host_name(self, host: str) -> None:
        if host in METADATA_HOSTNAMES:
            raise ScopeError("blocked_address", "Metadata service host names are always blocked.")
        if self.target_allowlist and not any(
            host == a or (a.startswith("*.") and host.endswith(a[1:])) for a in self.target_allowlist
        ):
            raise ScopeError("not_allowlisted", "Target is not in the configured target allowlist.")

    def resolve(self, host: str, port: int) -> list[str]:
        """Resolve and validate every address. Any disallowed address rejects the whole host."""
        self.check_host_name(host)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise ScopeError("dns_failure", f"Host name {host} could not be resolved.")
        ips = sorted({i[4][0] for i in infos})
        if not ips:
            raise ScopeError("dns_failure", f"Host name {host} has no addresses.")
        for ip in ips:
            self.check_ip(ip, port)
        return ips


@dataclass
class Scope:
    """Approved scope of one assessment: allowed origins on a single host."""
    host: str
    origins: list[str]
    approved_ips: list[str]

    @classmethod
    def for_target(cls, t: Target, ips: list[str]) -> "Scope":
        origins = [t.origin]
        if t.port in (80, 443):  # http/https twin of the same host on default ports
            for s, p in (("http", 80), ("https", 443)):
                o = origin_of(s, t.host, p)
                if o not in origins:
                    origins.append(o)
        return cls(host=t.host, origins=origins, approved_ips=ips)

    def url_in_scope(self, url: str) -> bool:
        try:
            p = urlsplit(url)
            if p.scheme not in ("http", "https") or p.username or p.password:
                return False
            port = p.port or (443 if p.scheme == "https" else 80)
            host = (p.hostname or "").rstrip(".").lower()
            try:
                host = str(ipaddress.ip_address(host))
            except ValueError:
                pass
        except ValueError:
            return False
        return origin_of(p.scheme, host, port) in self.origins

    def to_dict(self) -> dict:
        return {"host": self.host, "origins": self.origins, "approved_ips": self.approved_ips}


def strip_fragment(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
