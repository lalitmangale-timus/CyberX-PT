"""Canned tool outputs for WS_MOCK_TOOLS=1 (UI integration tests and offline demos only).
Findings produced from these are labelled '(mock adapter)' and never presented as real tool results."""
import json

MOCK_PREFIX = "[Mock adapter output — not produced by a real tool run] "


def nmap(ip: str, port: int) -> str:
    return (f'<?xml version="1.0"?><nmaprun><host><address addr="{ip}"/><ports><port protocol="tcp" portid="{port}">'
            '<state state="open"/><service name="http" product="MockHTTPd" version="1.0"/></port></ports></host></nmaprun>')


def nuclei(url: str) -> str:
    return "\n".join(json.dumps(x) for x in [
        {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection", "severity": "info", "tags": ["tech"]},
         "matcher-name": "mockhttpd", "matched-at": url, "type": "http"},
        {"template-id": "mock-exposed-panel", "info": {"name": "Mock Admin Panel Exposed", "severity": "low", "tags": ["exposure", "panel"],
         "remediation": "Restrict access to administrative interfaces."}, "matched-at": url.rstrip("/") + "/admin", "type": "http"},
    ])


def ffuf(origin: str) -> str:
    return json.dumps({"results": [
        {"input": {"FUZZ": "admin"}, "url": origin + "/admin", "status": 403, "length": 10},
        {"input": {"FUZZ": ".git/HEAD"}, "url": origin + "/.git/HEAD", "status": 200, "length": 23},
    ]})


def searchsploit(product: str, version: str) -> str:
    return json.dumps({"SEARCH": f"{product} {version}", "RESULTS_EXPLOIT": [
        {"Title": f"{product} {version} - Mock Reference Entry", "EDB-ID": "00000", "Type": "webapps", "Platform": "multiple"}]})
