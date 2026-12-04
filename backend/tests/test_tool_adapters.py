"""Adapter boundary: fixed argv, output parsing, scope filtering, process-tree timeout/cancel."""
import sys
import time

import pytest

from app.tool_registry import mock_outputs as mock
from app.tool_registry.adapters import (FfufAdapter, NmapAdapter, NucleiAdapter, SearchSploitAdapter, ToolCancelled,
                                        run_process)

IN = lambda u: u.startswith("http://lab.test")  # noqa: E731


def test_argv_is_scope_bound_and_conservative():
    nm = NmapAdapter().args("nmap", "203.0.113.5", 443, 120)
    assert nm[-1] == "203.0.113.5" and nm[nm.index("-p") + 1] == "443" and "--script" not in nm and "-sC" not in nm
    nu = NucleiAdapter().args("nuclei", "https://lab.test/", 120)
    assert "-ni" in nu and "-duc" in nu and "intrusive" in nu[nu.index("-etags") + 1] and "-fr" not in nu
    ff = FfufAdapter().args("ffuf", "https://lab.test", 60, "out.json")
    assert ff[ff.index("-t") + 1] == "2" and ff[ff.index("-rate") + 1] == "10" and "-r" not in ff
    ss = SearchSploitAdapter().args("searchsploit", "Apache&calc", "2.4.49|x")
    assert all(c not in "".join(ss[1:]) for c in "&|")


def test_parsers_normalize_and_filter_scope():
    r = NmapAdapter().parse(mock.nmap("203.0.113.5", 80))
    assert r.tech == [("MockHTTPd", "1.0")] and "open" in r.notes[0]
    out = mock.nuclei("http://lab.test/") + "\n" + '{"template-id":"x","info":{"severity":"high","tags":["cve"]},"matched-at":"http://evil.test/a"}'
    r = NucleiAdapter().parse(out, IN)
    assert len(r.findings) == 1 and r.findings[0]["location"] == "/admin" and r.findings[0]["status"] == "candidate"
    assert any("out-of-scope" in n for n in r.notes) and any("Technology detected" in n for n in r.notes)
    r = FfufAdapter().parse(mock.ffuf("http://lab.test") .replace("lab.test/admin", "evil.test/admin"), IN)
    assert [p["url"] for p in r.paths] == ["http://lab.test/.git/HEAD"]
    r = SearchSploitAdapter().parse(mock.searchsploit("MockHTTPd", "1.0"), "MockHTTPd", "1.0")
    assert r.findings[0]["severity"] == "Info" and r.findings[0]["confidence"] == "Low" and "No exploit was executed" in r.findings[0]["observation"]
    assert NucleiAdapter().parse("garbage\n{not json", IN).findings == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd wrapper behaviour")
def test_timeout_kills_wrapper_grandchildren(tmp_path):
    wrapper = tmp_path / "slowtool.cmd"
    wrapper.write_text("@echo off\r\nping -n 60 127.0.0.1 >nul\r\n")
    t0 = time.monotonic()
    rc, out, err, timed_out = run_process([str(wrapper)], 1.5, lambda: False)
    assert timed_out and time.monotonic() - t0 < 20
    t0 = time.monotonic()
    with pytest.raises(ToolCancelled):
        run_process([str(wrapper)], 60, lambda: time.monotonic() - t0 > 1)
    assert time.monotonic() - t0 < 20
    with pytest.raises(ValueError):
        run_process([str(wrapper), "a&calc"], 5, lambda: False)
