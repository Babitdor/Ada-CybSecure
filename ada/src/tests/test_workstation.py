"""Tests for Plan 3 — Nova-Secure workstation core (offline, no TUI/DB/LLM/network).

- engagement create/open/scope round-trip
- scan import (golden nmap XML) → graph nodes
- scope serialization round-trip
- memory facade disabled-fallback
- memory sync against a fake Neo4j/Qdrant

Run with:  python -m ada.src.tests.test_workstation
"""

import asyncio
import contextlib
import os
import sys
import tempfile
from pathlib import Path

NMAP_XML = (
    '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    '<address addr="1.2.3.4" addrtype="ipv4"/>'
    '<ports><port protocol="tcp" portid="80"><state state="open"/>'
    '<service name="http" product="nginx" version="1.18"/></port></ports>'
    '</host></nmaprun>'
)


async def test_engagement_roundtrip():
    from ada.src.engagement import EngagementManager
    from ada.src.tools.scope import Scope

    with tempfile.TemporaryDirectory() as d:
        os.environ["ADA_ENGAGEMENTS"] = d
        try:
            mgr = EngagementManager()
            mgr.create("acme", scope=Scope(domains={"example.com"}, cidrs=["10.0.0.0/24"]))
            reopened = mgr.open("acme")
            assert reopened.scope.is_in_scope("api.example.com")
            assert reopened.scope.is_in_scope("10.0.0.9")
            assert not reopened.scope.is_in_scope("evil.com")
            assert mgr.list() == ["acme"]
            assert Path(reopened.graph_dir).name == "deliverables"
        finally:
            del os.environ["ADA_ENGAGEMENTS"]
    print("  ✅ engagement create/open + scope persistence")


async def test_scope_serialization():
    from ada.src.tools.scope import Scope

    s = Scope(domains={"a.com"}, cidrs=["10.0.0.0/8"], allow_all=False)
    s2 = Scope.from_dict(s.to_dict())
    assert s2.domains == {"a.com"} and s2.cidrs == ["10.0.0.0/8"] and not s2.allow_all
    print("  ✅ scope to_dict/from_dict round-trip")


async def test_scan_import():
    from ada.src.tools.parsing import parse_scan_file

    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "scan.xml"
        f.write_text(NMAP_XML, encoding="utf-8")
        findings = await parse_scan_file(str(f))
        assert len(findings.hosts) == 1
        assert findings.hosts[0].address == "1.2.3.4"
        assert findings.hosts[0].open_ports == [80]
    print("  ✅ import_scan parses nmap XML into hosts")


async def test_memory_disabled_fallback():
    from ada.src.memory import MemoryStore

    # No ADA_NEO4J_URI / ADA_QDRANT_URL → both disabled, search is safe.
    for var in ("ADA_NEO4J_URI", "ADA_QDRANT_URL"):
        os.environ.pop(var, None)
    store = MemoryStore()
    assert store.enabled is False
    assert "disabled" in store.search("anything").lower()
    store.close()
    print("  ✅ memory facade safely disabled without DBs")


async def test_memory_sync_with_fakes():
    from ada.src.memory.sync import sync_engagement
    from ada.src.services.knowledge_graph import AttackGraph
    from ada.src.types.graph import HostNode, ServiceNode, Vulnerability

    graph = AttackGraph()
    graph.add_host(HostNode(address="1.1.1.1", services=[ServiceNode(port=443, service="https")]))
    graph.add_vulnerability(Vulnerability(cve="CVE-2021-1", title="x", severity="high", host="1.1.1.1"))

    class FakeNeo4j:
        enabled = True
        def __init__(self): self.synced = False
        def sync_graph(self, g, eng): self.synced = True

    class FakeQdrant:
        enabled = True
        def __init__(self): self.items = None
        def upsert_findings(self, items): self.items = items

    neo, qd = FakeNeo4j(), FakeQdrant()
    sync_engagement(graph, "acme", neo4j=neo, qdrant=qd)
    assert neo.synced is True
    assert qd.items and any("vulnerability" == m["type"] for _, _, m in qd.items)
    print("  ✅ memory sync pushes graph → neo4j + qdrant")


async def main() -> int:
    tests = [
        ("engagement round-trip", test_engagement_roundtrip),
        ("scope serialization", test_scope_serialization),
        ("scan import", test_scan_import),
        ("memory disabled fallback", test_memory_disabled_fallback),
        ("memory sync (fakes)", test_memory_sync_with_fakes),
    ]
    print(f"\n{'='*50}\n  Nova-Secure Workstation — Tests\n{'='*50}\n")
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
    print(f"\n{'='*50}\n  Results: {passed} passed, {failed} failed\n{'='*50}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(asyncio.run(main()))
