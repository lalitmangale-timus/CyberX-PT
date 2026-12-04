import ipaddress

import pytest

from app.reports.csv_export import safe_cell
from app.evidence.redact import redact_set_cookie, redact_text, redact_url
from app.security.scope import Scope, ScopeError, ScopePolicy, normalize_target


@pytest.mark.parametrize("raw,code", [
    ("", "invalid_target"),
    ("ftp://example.com", "unsupported_protocol"),
    ("file:///etc/passwd", "unsupported_protocol"),
    ("javascript:alert(1)", "invalid_target"),
    ("https://user:pass@example.com", "credentials_in_url"),
    ("https://user@example.com", "credentials_in_url"),
    ("https://exa mple.com", "invalid_target"),
    ("https://example.com:99999", "invalid_target"),
    ("https://exa_mple!.com", "invalid_target"),
])
def test_normalize_rejects(raw, code):
    with pytest.raises(ScopeError) as e:
        normalize_target(raw)
    assert e.value.code == code


def test_normalize_accepts_domain_url_ip():
    t = normalize_target("Example.COM")
    assert (t.scheme, t.host, t.port, t.path, t.origin) == ("https", "example.com", 443, "/", "https://example.com")
    t = normalize_target("http://10.0.0.5:8080/app#frag")
    assert t.is_ip and t.origin == "http://10.0.0.5:8080" and t.path == "/app"
    assert normalize_target("https://[::1]:8443/").origin == "https://[::1]:8443"
    assert normalize_target("https://bücher.de").host == "xn--bcher-kva.de"


def test_policy_blocks_private_metadata_and_self():
    p = ScopePolicy()
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "100.64.0.1", "::1", "fc00::1"):
        with pytest.raises(ScopeError) as e:
            p.check_ip(ip)
        assert e.value.code == "private_address"
    lab = ScopePolicy(lab_networks=[ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("169.254.0.0/16")], self_port=8765)
    lab.check_ip("127.0.0.1", 8080)  # allowed by lab policy
    with pytest.raises(ScopeError):
        lab.check_ip("169.254.169.254")  # metadata always blocked, even if a lab policy lists it
    with pytest.raises(ScopeError):
        lab.check_ip("127.0.0.1", 8765)  # never the CyberX PT server itself
    with pytest.raises(ScopeError):
        lab.check_ip("::ffff:169.254.169.254")  # IPv4-mapped bypass
    p.check_ip("93.184.216.34")  # public is fine
    with pytest.raises(ScopeError):
        p.check_host_name("metadata.google.internal")


def test_allowlist():
    p = ScopePolicy(target_allowlist=["app.example.com", "*.lab.example.org"])
    p.check_host_name("app.example.com")
    p.check_host_name("x.lab.example.org")
    with pytest.raises(ScopeError):
        p.check_host_name("evil.com")


def test_scope_origins():
    s = Scope.for_target(normalize_target("https://example.com/app"), ["93.184.216.34"])
    assert s.origins == ["https://example.com", "http://example.com"]
    assert s.url_in_scope("https://example.com/x?y=1")
    assert s.url_in_scope("http://example.com:80/")
    assert not s.url_in_scope("https://sub.example.com/")
    assert not s.url_in_scope("https://example.com:8443/")
    assert not s.url_in_scope("https://u:p@example.com/")
    assert not s.url_in_scope("ftp://example.com/")
    s2 = Scope.for_target(normalize_target("http://127.0.0.1:8080"), ["127.0.0.1"])
    assert s2.origins == ["http://127.0.0.1:8080"]
    assert not s2.url_in_scope("http://127.0.0.1:8081/")


def test_redaction_and_formula_escaping():
    assert redact_set_cookie("sessionid=abc; Path=/; HttpOnly") == "sessionid=<redacted>; Path=/; HttpOnly"
    assert "abc" not in redact_url("https://x.com/a?token=abc&q=1")
    assert "q=1" in redact_url("https://x.com/a?token=abc&q=1")
    assert "<redacted" in redact_text("password=hunter2 and user@example.com and Bearer abc.def")
    assert "hunter2" not in redact_text("password=hunter2")
    for bad in ("=HYPERLINK(\"x\")", "+1+1", "-2", "@SUM(A1)", "\tx", " =1"):
        assert safe_cell(bad).startswith("'"), bad
    assert safe_cell("Missing CSP") == "Missing CSP"


def test_connected_peer_is_validated_even_if_dns_check_passes(lab):
    """DNS-rebinding defence: the address actually connected to is re-checked after the connection is made."""
    from app.security.http_client import ScopedClient

    class LyingDns(ScopePolicy):
        def resolve(self, host, port):
            return ["93.184.216.34"]  # pretend the name resolved to a public address

    t = normalize_target(lab + "/")
    client = ScopedClient(Scope.for_target(t, ["93.184.216.34"]), LyingDns(), {"max_requests": 5, "max_seconds": 30, "delay": 0})
    with pytest.raises(ScopeError) as e:
        client.get(t.url)
    assert e.value.code == "private_address"
    assert client.requests_made == 1


def test_out_of_scope_url_and_budget(lab):
    from app.security.http_client import BudgetExceeded, ScopedClient
    t = normalize_target(lab + "/")
    pol = ScopePolicy(lab_networks=[ipaddress.ip_network("127.0.0.1/32")])
    client = ScopedClient(Scope.for_target(t, ["127.0.0.1"]), pol, {"max_requests": 2, "max_seconds": 30, "delay": 0})
    with pytest.raises(ScopeError):
        client.get("http://example.com/")
    r = client.get(lab + "/redirect-out")
    assert r.status == 302 and r.blocked_redirect == "http://evil.example.net/landing"
    client.get(lab + "/")
    with pytest.raises(BudgetExceeded):
        client.get(lab + "/about")
    with pytest.raises(ValueError):
        client.get(lab + "/", method="POST")
