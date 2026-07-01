"""Tests for the production tool pipeline (Execute → Parse → Persist → Enrich).

Runs fully offline/deterministic — no real tools, no network:
- ToolExecutor command construction from registry templates
- parser wrappers → graph nodes (golden fixtures)
- ingest_findings → attack graph
- CVEMatcher → Vulnerability type mapping (the bug fix)
- run() end-to-end with a fake execution backend

Run with:  python -m ada.src.tests.test_tool_pipeline
"""

import asyncio
import contextlib
import sys
import tempfile
from pathlib import Path

# ── fixtures ──────────────────────────────────────────────────────────

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <status state="up"/>
  <address addr="93.184.216.34" addrtype="ipv4"/>
  <hostnames><hostname name="example.com"/></hostnames>
  <ports>
   <port protocol="tcp" portid="80">
    <state state="open"/>
    <service name="http" product="nginx" version="1.18.0"/>
   </port>
   <port protocol="tcp" portid="443">
    <state state="open"/>
    <service name="https" product="nginx" version="1.18.0"/>
   </port>
  </ports>
 </host>
</nmaprun>
"""

NUCLEI_JSONL = (
    '{"template-id":"tech-detect","info":{"name":"Tech Detect","severity":"info"},'
    '"host":"example.com","matched-at":"http://example.com"}\n'
    '{"template-id":"CVE-2021-1234","info":{"name":"Some RCE","severity":"high",'
    '"reference":["https://nvd.nist.gov/vuln/detail/CVE-2021-1234"]},'
    '"host":"example.com","matched-at":"http://example.com/x"}\n'
)

FFUF_JSON = (
    '{"results":[{"url":"http://example.com/admin","status":200,"length":10,'
    '"words":2,"lines":1,"content-type":"text/html"}]}'
)


# ── ToolExecutor.build_command ────────────────────────────────────────

async def test_build_command():
    from ada.src.tools.executor import ToolExecutor, ToolExecutionError

    with tempfile.TemporaryDirectory() as ws:
        ex = ToolExecutor(ws)

        argv, out = ex.build_command("nmap", "example.com")
        assert argv[0] == "nmap" and "example.com" in argv, argv
        assert "-oX" in argv and out is not None and out.endswith(".xml"), (argv, out)

        # sqlmap template has no {output} → no output file
        argv2, out2 = ex.build_command("sqlmap", "http://example.com/?id=1")
        assert out2 is None and argv2[0] == "sqlmap", (argv2, out2)

        # ffuf requires a wordlist → error if not supplied
        try:
            ex.build_command("ffuf", "http://example.com")
            raise AssertionError("expected ToolExecutionError for missing wordlist")
        except ToolExecutionError:
            pass

        # unknown tool → error
        try:
            ex.build_command("definitely-not-a-tool", "x")
            raise AssertionError("expected ToolExecutionError for unknown tool")
        except ToolExecutionError:
            pass
    print("  ✅ build_command fills templates, output files, and validates inputs")


# ── parsers (golden fixtures) ─────────────────────────────────────────

async def test_parse_nmap():
    from ada.src.tools.executor import ExecuteResult
    from ada.src.tools.parsing import parse

    with tempfile.TemporaryDirectory() as ws:
        f = Path(ws) / "nmap.xml"
        f.write_text(NMAP_XML, encoding="utf-8")
        result = ExecuteResult(tool="nmap", command=[], exit_code=0, output_file=str(f))
        findings = await parse(result, "example.com")
        assert len(findings.hosts) == 1, findings.counts()
        host = findings.hosts[0]
        assert host.address == "93.184.216.34"
        assert sorted(s.port for s in host.services) == [80, 443]
    print("  ✅ nmap XML → HostNode with services")


async def test_parse_nuclei():
    from ada.src.tools.executor import ExecuteResult
    from ada.src.tools.parsing import parse

    with tempfile.TemporaryDirectory() as ws:
        f = Path(ws) / "nuclei.jsonl"
        f.write_text(NUCLEI_JSONL, encoding="utf-8")
        result = ExecuteResult(tool="nuclei", command=[], exit_code=0, output_file=str(f))
        findings = await parse(result, "example.com")
        assert len(findings.vulnerabilities) == 2, findings.counts()
        sev = {v.severity for v in findings.vulnerabilities}
        assert "high" in sev and "info" in sev, sev
        assert all(v.host == "example.com" for v in findings.vulnerabilities)
    print("  ✅ nuclei JSONL → Vulnerability findings")


async def test_parse_ffuf():
    from ada.src.tools.executor import ExecuteResult
    from ada.src.tools.parsing import parse

    with tempfile.TemporaryDirectory() as ws:
        f = Path(ws) / "ffuf.json"
        f.write_text(FFUF_JSON, encoding="utf-8")
        result = ExecuteResult(tool="ffuf", command=[], exit_code=0, output_file=str(f))
        findings = await parse(result, "example.com")
        assert len(findings.endpoints) == 1, findings.counts()
        assert findings.endpoints[0].url == "http://example.com/admin"
        assert findings.endpoints[0].status_code == 200
    print("  ✅ ffuf JSON → EndpointNode")


# ── ingest_findings ───────────────────────────────────────────────────

async def test_ingest_findings():
    from ada.src.services.knowledge_graph import AttackGraph, ingest_findings
    from ada.src.tools.parsing import Findings
    from ada.src.types.graph import HostNode, ServiceNode, Vulnerability

    graph = AttackGraph()
    findings = Findings(
        hosts=[HostNode(address="10.0.0.1", services=[ServiceNode(port=22, service="ssh")])],
        vulnerabilities=[Vulnerability(cve="CVE-2020-1", title="x", severity="high", host="10.0.0.1")],
    )
    counts = ingest_findings(graph, findings)
    assert counts == {"hosts": 1, "vulnerabilities": 1, "endpoints": 0, "credentials": 0}, counts
    assert graph.stats["hosts"] == 1 and graph.stats["vulnerabilities"] == 1
    print("  ✅ ingest_findings merges nodes into the attack graph")


# ── CVEMatcher type mapping (the bug fix) ─────────────────────────────

async def test_cve_matcher_types():
    from ada.src.services.cve_intelligence.cve_matcher import CVEMatcher, _norm_severity
    from ada.src.services.cve_intelligence.nvd_client import NVDVulnerability

    assert _norm_severity("none") == "info"
    assert _norm_severity("CRITICAL") == "critical"

    nvd = NVDVulnerability(
        cve_id="CVE-2021-44228",
        description="Log4Shell RCE",
        cvss_v3_score=10.0,
        cvss_v3_vector="CVSS:3.1/AV:N",
        cvss_v2_score=None,
        severity="critical",
        published="2021-12-10",
        modified="2021-12-14",
        references=["https://ref"],
        affected_products=["cpe:2.3:a:apache:log4j"],
        weaknesses=["CWE-502"],
        exploitability_score=3.9,
        impact_score=6.0,
    )
    # This used to TypeError on nonexistent fields.
    vuln = CVEMatcher._nvd_to_vulnerability(
        nvd, host="10.0.0.1", service="http",
        has_public_exploit=True, exploit_references=["https://exploit"], in_kev=True,
    )
    assert vuln.cve == "CVE-2021-44228"
    assert vuln.severity == "critical"
    assert vuln.cvss_score == 10.0
    assert vuln.cwe == "CWE-502"
    assert vuln.exploit_available is True and vuln.exploitable is True
    assert vuln.exploit_reference == "https://exploit"
    assert vuln.in_kev is True
    assert vuln.metadata["impact_score"] == 6.0
    print("  ✅ CVEMatcher maps NVD data onto the real Vulnerability schema")


# ── end-to-end run() with a fake backend ──────────────────────────────

async def test_executor_run_with_fake_backend():
    from ada.src.tools.executor import ToolExecutor
    from ada.src.tools.parsing import parse
    from ada.src.tools.tool_registry import SecurityTool

    class FakeBackend:
        async def run(self, command, *, cwd, timeout, network=None, env=None, image=None,
                       needs_raw_socket=False):
            # Emulate nmap writing its -oX output file.
            if "-oX" in command:
                out = command[command.index("-oX") + 1]
                Path(out).write_text(NMAP_XML, encoding="utf-8")
            return (0, "fake stdout", "")

    # Force availability so the test doesn't depend on nmap being installed.
    orig = SecurityTool.is_available
    SecurityTool.is_available = property(lambda self: True)
    try:
        with tempfile.TemporaryDirectory() as ws:
            ex = ToolExecutor(ws, backend=FakeBackend())
            result = await ex.run("nmap", "example.com")
            assert result.ok, (result.exit_code, result.error)
            assert result.output_file and Path(result.output_file).exists()
            findings = await parse(result, "example.com")
            assert len(findings.hosts) == 1
    finally:
        SecurityTool.is_available = orig
    print("  ✅ ToolExecutor.run → output file → parsed findings (fake backend)")


async def main() -> int:
    tests = [
        ("build_command", test_build_command),
        ("parse nmap", test_parse_nmap),
        ("parse nuclei", test_parse_nuclei),
        ("parse ffuf", test_parse_ffuf),
        ("ingest_findings", test_ingest_findings),
        ("CVEMatcher types", test_cve_matcher_types),
        ("executor run (fake backend)", test_executor_run_with_fake_backend),
    ]

    print(f"\n{'='*50}")
    print("  Tool Pipeline — Tests")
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
