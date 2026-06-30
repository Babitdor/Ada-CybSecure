"""Offline tests for the CyberHarness additions.

Fully deterministic — no network, no real tools, no LLM:
- onion v3 scope validation (v2 hard-reject, v3 accept)
- executor routing (Tor env injection, sandbox air-gap + image selection)
- Finding Packet build/write/read round-trip
- plugin harness registration into the registry + agent tool factories
- report rendering for all three template types

Run with:  python -m ada.src.tests.test_cyberharness
"""

import asyncio
import contextlib
import sys
import tempfile


async def test_onion_scope():
    from ada.src.tools.scope import Scope, is_v3_onion

    v3 = "a" * 56 + ".onion"
    v2 = "b" * 16 + ".onion"
    assert is_v3_onion(v3) and not is_v3_onion(v2)

    s = Scope(domains={v3})
    assert s.is_in_scope("http://" + v3 + "/x")
    assert not s.is_in_scope(v2)

    # v2 is rejected even with enforcement disabled (deanonymization control).
    allow = Scope(allow_all=True)
    assert not allow.is_in_scope(v2)
    assert allow.is_in_scope(v3)

    # Non-onion behavior unchanged.
    web = Scope.from_target("https://app.example.com")
    assert web.is_in_scope("api.app.example.com") and not web.is_in_scope("evil.com")
    print("  ✅ onion v3 scope (v2 rejected, v3 accepted, clearnet intact)")


async def test_executor_routing():
    from ada.src.tools.executor import ToolExecutor
    from ada.src.tools.tool_registry import ToolRegistry

    reg = ToolRegistry(load_plugins=False)
    ex = ToolExecutor(".")

    net, env, needs, image = ex._routing(reg.get("nmap"), "a" * 56 + ".onion")
    assert needs and net == "ada-tor" and "SOCKS_PROXY" in env and image is None

    net, env, needs, image = ex._routing(reg.get("radare2"), "/tmp/sample")
    assert net == "none" and not needs and image == "ada-binary-sandbox:latest"

    net, env, needs, image = ex._routing(reg.get("metasploit"), "x")
    assert net == "none" and image == "ada-vuln-sandbox:latest"

    net, env, needs, image = ex._routing(reg.get("nmap"), "example.com")
    assert net is None and not needs and image is None
    print("  ✅ executor routing (tor env, sandbox air-gap + image)")


async def test_proxychains_wrap():
    import os

    from ada.src.tools.executor import ContainerExecutionBackend, HostExecutionBackend, ToolExecutor

    # Container backend always carries proxychains4 → command is wrapped.
    ex = ToolExecutor(".", backend=ContainerExecutionBackend())
    w = ex._tor_wrap(["nmap", "-sV", "x.onion"])
    assert w[:4] == ["proxychains4", "-q", "-f", "/etc/proxychains4.conf"] and w[4] == "nmap"

    # Opt-out env disables wrapping.
    os.environ["ADA_TOR_PROXYCHAINS"] = "0"
    try:
        assert ex._tor_wrap(["nmap"]) == ["nmap"]
    finally:
        del os.environ["ADA_TOR_PROXYCHAINS"]

    # Host backend skips the wrap when proxychains4 isn't installed.
    import shutil
    exh = ToolExecutor(".", backend=HostExecutionBackend())
    if shutil.which("proxychains4") is None:
        assert exh._tor_wrap(["nmap"]) == ["nmap"]
    print("  ✅ proxychains4 Tor wrapping (container wraps, opt-out, host fallback)")


async def test_finding_packet_roundtrip():
    from ada.src.services.knowledge_graph import AttackGraph
    from ada.src.types.finding_packet import (
        FindingPacket,
        build_packet_from_graph,
        read_packets,
        write_packet,
    )
    from ada.src.types.graph import HostNode, Vulnerability

    g = AttackGraph(target="example.com")
    g.add_host(HostNode(address="10.0.0.5"))
    g.add_vulnerability(Vulnerability(id="v1", host="10.0.0.5", title="RCE", severity="critical"))

    pkt = build_packet_from_graph(agent="reconnaissance", session_id="s1", graph=g, transport="TOR")
    assert pkt.next_agent_suggestion == "vulnerability-assessment"
    assert any("critical" in h.lower() for h in pkt.risk_hints)
    assert FindingPacket.from_dict(pkt.to_dict()).to_dict() == pkt.to_dict()

    d = tempfile.mkdtemp()
    write_packet(d, pkt)
    got = read_packets(d)
    assert len(got) == 1 and got[0].agent == "reconnaissance"
    print("  ✅ finding packet build / write / read round-trip")


async def test_plugin_harness():
    from ada.src.core.plugin_loader import PluginHarness
    from ada.src.tools.agent_tools import TOOL_FACTORIES, build_tools
    from ada.src.tools.tool_registry import SecurityTool, ToolCommand, ToolRegistry

    reg = ToolRegistry(load_plugins=False)
    h = PluginHarness(reg)

    async def run_demo(target: str) -> str:
        "Demo plugin tool."
        return "ok " + target

    h.register_tool(name="demo_tool", executor=run_demo, requires_tor=True)
    h.register_cli_tool(SecurityTool(
        name="zmap", description="d", category="recon", binary="zmap",
        commands={"s": ToolCommand(name="s", description="d",
                                   command_template="zmap {target} -o {output}", output_format="json")},
    ))
    assert reg.get("zmap") is not None
    assert "demo_tool" in TOOL_FACTORIES
    assert build_tools(["demo_tool"], ".")[0].name == "demo_tool"
    print("  ✅ plugin harness registers CLI + agent tools")


async def test_report_rendering():
    from ada.src.services import reporting
    from ada.src.services.knowledge_graph import AttackGraph
    from ada.src.types.graph import HostNode, Vulnerability

    g = AttackGraph(target="example.com")
    g.add_host(HostNode(address="10.0.0.5"))
    g.add_vulnerability(Vulnerability(id="v1", host="10.0.0.5", title="X", severity="high", cvss_score=7.5))

    for t in ("technical", "executive", "scorecard"):
        out = reporting.render_report(g, engagement="acme", report_type=t)
        assert out.strip()
    print("  ✅ report rendering (technical / executive / scorecard)")


async def main() -> int:
    tests = [
        ("onion scope", test_onion_scope),
        ("executor routing", test_executor_routing),
        ("proxychains wrap", test_proxychains_wrap),
        ("finding packet", test_finding_packet_roundtrip),
        ("plugin harness", test_plugin_harness),
        ("report rendering", test_report_rendering),
    ]
    print(f"\n{'='*50}\n  CyberHarness — Additions Tests\n{'='*50}\n")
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
