"""Tests for Phase 2 — reliability & safety.

Offline/deterministic (no network, no real tools):
- Scope enforcement (domains/CIDRs, subdomains, IPs, allow_all)
- ToolExecutor refuses out-of-scope targets
- DiskCache hit / miss / TTL expiry
- HTTP retry with backoff (httpx MockTransport: 503, 503, 200)
- tool-invocation audit logging

Run with:  python -m ada.src.tests.test_phase2
"""

import asyncio
import contextlib
import os
import sys
import tempfile
from pathlib import Path


# ── scope ─────────────────────────────────────────────────────────────

async def test_scope_domains():
    from ada.src.tools.scope import Scope

    s = Scope.from_target("https://app.example.com/login")
    assert s.is_in_scope("app.example.com")
    assert s.is_in_scope("https://app.example.com/x")
    assert s.is_in_scope("api.app.example.com")  # subdomain
    assert not s.is_in_scope("evil.com")
    assert not s.is_in_scope("notexample.com")
    print("  ✅ scope: domain + subdomain matching")


async def test_scope_ips_and_all():
    from ada.src.tools.scope import Scope

    s = Scope.from_target("10.0.0.5", extra_cidrs=["192.168.1.0/24"])
    assert s.is_in_scope("10.0.0.5")
    assert not s.is_in_scope("10.0.0.6")
    assert s.is_in_scope("192.168.1.42")
    assert not s.is_in_scope("8.8.8.8")

    allow = Scope.from_target("example.com", allow_all=True)
    assert allow.is_in_scope("anything.else.com")
    print("  ✅ scope: CIDR membership + allow_all bypass")


async def test_executor_refuses_out_of_scope():
    from ada.src.tools.executor import ToolExecutor
    from ada.src.tools.scope import Scope

    with tempfile.TemporaryDirectory() as ws:
        ex = ToolExecutor(ws, scope=Scope(domains={"example.com"}))
        result = await ex.run("nmap", "evil.com")
        assert not result.ok
        assert "OUT OF SCOPE" in (result.error or ""), result.error
    print("  ✅ executor refuses out-of-scope targets before running")


# ── disk cache ────────────────────────────────────────────────────────

async def test_disk_cache():
    from ada.src.services.cache import DiskCache

    with tempfile.TemporaryDirectory() as d:
        os.environ["ADA_CACHE_DIR"] = d
        try:
            cache = DiskCache("test")
            assert cache.get_json("k", max_age_s=100) is None  # miss
            cache.set_json("k", {"v": 1})
            assert cache.get_json("k", max_age_s=100) == {"v": 1}  # hit
            assert cache.get_json("k", max_age_s=0) is None  # expired (age > 0)
            assert cache.age_seconds("k") is not None
        finally:
            del os.environ["ADA_CACHE_DIR"]
    print("  ✅ DiskCache: miss / hit / TTL expiry")


# ── HTTP retry ────────────────────────────────────────────────────────

async def test_http_retry_backoff():
    import httpx

    from ada.src.services.cve_intelligence._http import get_json_with_retries

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        data = await get_json_with_retries(client, "http://intel/test", base_delay=0.01)
    assert data == {"ok": True}
    assert calls["n"] == 3, calls
    print("  ✅ HTTP retry recovers after transient 503s")


async def test_http_retry_raises_on_hard_error():
    import httpx

    from ada.src.services.cve_intelligence._http import get_json_with_retries

    transport = httpx.MockTransport(lambda req: httpx.Response(404))
    async with httpx.AsyncClient(transport=transport) as client:
        try:
            await get_json_with_retries(client, "http://intel/missing", base_delay=0.01)
            raise AssertionError("expected HTTPStatusError for 404")
        except httpx.HTTPStatusError:
            pass
    print("  ✅ HTTP retry raises immediately on non-retryable 404")


# ── audit ─────────────────────────────────────────────────────────────

async def test_tool_audit_log():
    import json

    from ada.src.tools.agent_tools import _audit_tool_invocation

    with tempfile.TemporaryDirectory() as ws:
        _audit_tool_invocation(ws, {"tool": "nmap", "target": "example.com", "status": "ok"})
        log = Path(ws) / ".shannon" / "audit" / "tool_invocations.jsonl"
        assert log.exists()
        rec = json.loads(log.read_text(encoding="utf-8").strip())
        assert rec["tool"] == "nmap" and rec["status"] == "ok" and "ts" in rec
    print("  ✅ tool invocations are audit-logged as JSONL")


async def main() -> int:
    tests = [
        ("scope domains", test_scope_domains),
        ("scope ips/all", test_scope_ips_and_all),
        ("executor out-of-scope", test_executor_refuses_out_of_scope),
        ("disk cache", test_disk_cache),
        ("http retry", test_http_retry_backoff),
        ("http retry hard error", test_http_retry_raises_on_hard_error),
        ("tool audit", test_tool_audit_log),
    ]

    print(f"\n{'='*50}")
    print("  Phase 2 — Reliability & Safety Tests")
    print(f"{'='*50}\n")

    passed = failed = 0
    for label, fn in tests:
        try:
            await fn()
            passed += 1
        except Exception as e:
            print(f"  ✗ {label}: {e}")
            import traceback
            traceback.print_exc()
            failed += 1

    print(f"\n{'='*50}")
    print(f"  Results: {passed} passed, {failed} failed")
    print(f"{'='*50}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(asyncio.run(main()))
