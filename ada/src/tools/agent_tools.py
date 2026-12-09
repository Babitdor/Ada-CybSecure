"""LangChain tools exposed to standalone security agents.

These wrap capabilities that already exist in the codebase so an agent can
actually *do* things rather than only describe them, and they return a
**structured, normalized** result instead of raw stdout:

- ``run_security_tool`` — execute a registered CLI tool, parse its output into
  attack-graph nodes, persist them, and return a concise structured summary.
- ``cve_lookup`` / ``mitre_lookup`` — query the CVE-intelligence services
  (NVD keyword search enriched with CISA-KEV "actively exploited" flags).
- ``query_attack_graph`` — read the shared engagement knowledge graph.

Tools that need engagement context (workspace path) are built per-run via
:func:`build_tools`, which binds that context through closures.
"""

from __future__ import annotations

import contextlib
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from langchain_core.tools import StructuredTool

from ada.src.tools.tool_registry import ToolRegistry

if TYPE_CHECKING:
    import re
    from ada.src.tools.scope import Scope

logger = logging.getLogger(__name__)

__all__ = ["build_tools", "TOOL_FACTORIES", "ToolResult", "available_tools"]

# Max characters of any text returned to the model (keeps context bounded).
_MAX_OUTPUT_CHARS = 6000


def _audit_tool_invocation(workspace: str, record: dict[str, Any]) -> None:
    """Append a structured record of a tool run to the engagement audit log."""
    try:
        audit_dir = Path(workspace) / ".shannon" / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **record}
        with open(audit_dir / "tool_invocations.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except Exception as exc:  # never let auditing break a tool call
        logger.debug("tool audit write failed: %s", exc)


def available_tools() -> list[str]:
    """Names of registered CLI security tools."""
    return sorted(ToolRegistry().check_all())


def _truncate(text: str) -> str:
    if len(text) <= _MAX_OUTPUT_CHARS:
        return text
    return text[:_MAX_OUTPUT_CHARS] + f"\n... [truncated, {len(text) - _MAX_OUTPUT_CHARS} more chars]"


@dataclass
class ToolResult:
    """Structured return contract shared by the agent tools."""

    status: str  # "ok" | "error" | "empty"
    summary: str
    findings_added: dict[str, int] = field(default_factory=dict)
    raw_output_path: str | None = None
    error: str | None = None

    def render(self) -> str:
        """Render to a compact, model-friendly string."""
        lines = [f"[{self.status}] {self.summary}"]
        if self.findings_added:
            added = ", ".join(f"{k}={v}" for k, v in self.findings_added.items() if v)
            if added:
                lines.append(f"graph updated: {added}")
        if self.raw_output_path:
            lines.append(f"raw output: {self.raw_output_path}")
        if self.error:
            lines.append(f"error: {self.error}")
        return _truncate("\n".join(lines))


def _agent_path(path: "str | Path | None", workspace: str) -> str | None:
    """A path as the agent's file tools see it ("/scratchpad/x.xml"), not a host path.

    The deepagents filesystem is rooted at the workspace and rejects host paths.
    """
    if not path:
        return None
    try:
        return "/" + Path(path).resolve().relative_to(Path(workspace).resolve()).as_posix()
    except ValueError:  # outside the workspace: leave it as is
        return str(path)


# ── run_security_tool ─────────────────────────────────────────────────

def _make_run_security_tool(
    workspace: str, scope: "Scope | None" = None, *, tor: bool = False
) -> StructuredTool:
    from ada.src.services.git_manager import deliverables_dir

    async def run_security_tool(tool: str, target: str, command: str = "") -> str:
        """Run a registered security tool against a target and record findings.

        Executes the named tool (built from a safe, fixed command template — you
        do NOT pass raw shell), parses its output into the attack graph, and
        returns a structured summary of what was found.

        Args:
            tool: Tool name. One of: nmap, nuclei, subfinder, whatweb, ffuf,
                  naabu, amass, sqlmap, schemathesis, yara, masscan, dnsx,
                  httpx, katana, gau, tlsx, nikto, trivy, gobuster, dalfox,
                  commix, prowler, bloodhound-python, crackmapexec, exiftool,
                  searchsploit, theHarvester, recon-ng, dnstwist,
                  volatility3, tshark, sleuthkit, docker-bench-security.
            target: The target (domain, URL, or host) — must be in scope.
            command: Optional command *template name* for the tool, e.g. "scan"
                  (defaults to the tool's primary command). Never a shell
                  command line: the error lists the valid names.

        Returns a structured result: status, findings added to the graph, and
        the path to the raw tool output (kept in scratchpad/ for evidence).
        """
        from ada.src.tools.executor import ToolExecutor
        from ada.src.tools.parsing import parse

        executor = ToolExecutor(workspace, scope=scope, tor=tor)
        result = await executor.run(tool, target, command_name=command or None)

        if result.error:
            _audit_tool_invocation(workspace, {
                "tool": tool, "target": target, "status": "error",
                "error": result.error, "exit_code": result.exit_code,
            })
            return ToolResult(status="error", summary=f"{tool} did not run", error=result.error).render()

        findings = await parse(result, target)
        added: dict[str, int] = {}
        if findings.total:
            try:
                from ada.src.services.knowledge_graph import AttackGraph, ingest_findings

                deliverables = str(deliverables_dir(workspace))
                graph = AttackGraph.load_from_workspace(deliverables)
                added = ingest_findings(graph, findings)
                graph.save_to_workspace(deliverables)
            except Exception as exc:
                logger.warning("Failed to persist findings from %s: %s", tool, exc)

        status = "ok" if findings.total else "empty"
        summary_bits = [f"{tool} finished (exit {result.exit_code}, {result.duration_ms}ms)"]
        if findings.total:
            summary_bits.append(_summarize_findings(findings))
        else:
            summary_bits.append("no structured findings parsed")

        _audit_tool_invocation(workspace, {
            "tool": tool, "target": target, "status": status,
            "command": result.command_str, "exit_code": result.exit_code,
            "duration_ms": result.duration_ms, "findings_added": added,
            "raw_output": result.output_file,
        })
        return ToolResult(
            status=status,
            summary="; ".join(summary_bits),
            findings_added=added,
            raw_output_path=_agent_path(result.output_file, workspace),
        ).render()

    return StructuredTool.from_function(
        coroutine=run_security_tool,
        name="run_security_tool",
        description=run_security_tool.__doc__,
    )


def _make_run_security_tool_streaming(
    workspace: str, scope: "Scope | None" = None, *, tor: bool = False
) -> StructuredTool:
    """Streaming variant of ``run_security_tool`` — publishes live output.

    Uses :meth:`ToolExecutor.run_streaming` and emits ``tool_output`` custom
    events (via ``dispatch_custom_event``) so the TUI can render
    stdout/stderr incrementally in the chat transcript while the subprocess
    runs. Falls back to the buffered ``run()`` path when the execution
    backend doesn't support streaming (e.g. container).
    """
    from ada.src.services.git_manager import deliverables_dir

    async def run_security_tool_streaming(tool: str, target: str, command: str = "") -> str:
        """Run a registered security tool against a target and record findings.

        (Same contract as ``run_security_tool`` — streams stdout/stderr
        into the chat transcript while the tool runs.)
        """
        from ada.src.tools.executor import ToolExecutor
        from ada.src.tools.parsing import parse

        executor = ToolExecutor(workspace, scope=scope, tor=tor)

        if executor.is_streamable:
            result = await _run_streaming_inner(executor, tool, target, command, workspace)
        else:
            result = await executor.run(tool, target, command_name=command or None)

        if result.error:
            _audit_tool_invocation(workspace, {
                "tool": tool, "target": target, "status": "error",
                "error": result.error, "exit_code": result.exit_code,
            })
            return ToolResult(status="error", summary=f"{tool} did not run", error=result.error).render()

        findings = await parse(result, target)
        added: dict[str, int] = {}
        if findings.total:
            try:
                from ada.src.services.knowledge_graph import AttackGraph, ingest_findings

                deliverables = str(deliverables_dir(workspace))
                graph = AttackGraph.load_from_workspace(deliverables)
                added = ingest_findings(graph, findings)
                graph.save_to_workspace(deliverables)
            except Exception as exc:
                logger.warning("Failed to persist findings from %s: %s", tool, exc)

        status = "ok" if findings.total else "empty"
        summary_bits = [f"{tool} finished (exit {result.exit_code}, {result.duration_ms}ms)"]
        if findings.total:
            summary_bits.append(_summarize_findings(findings))
        else:
            summary_bits.append("no structured findings parsed")

        _audit_tool_invocation(workspace, {
            "tool": tool, "target": target, "status": status,
            "command": result.command_str, "exit_code": result.exit_code,
            "duration_ms": result.duration_ms, "findings_added": added,
            "raw_output": result.output_file, "streamed": executor.is_streamable,
        })
        return ToolResult(
            status=status,
            summary="; ".join(summary_bits),
            findings_added=added,
            raw_output_path=_agent_path(result.output_file, workspace),
        ).render()

    return StructuredTool.from_function(
        coroutine=run_security_tool_streaming,
        name="run_security_tool",
        description=run_security_tool_streaming.__doc__,
    )


async def _run_streaming_inner(
    executor: "ToolExecutor", tool: str, target: str, command: str, workspace: str
) -> "ExecuteResult":
    """Drive ``executor.run_streaming``, emitting ``tool_output`` events.

    ``run_streaming`` yields ``("out"|"err", line)`` for each live line and a
    terminal ``("end", json)`` whose payload is an :class:`ExecuteResult` as
    JSON. Lines are forwarded as custom events so the transcript renders them
    while the subprocess is still running.
    """
    import json

    from langchain_core.callbacks import dispatch_custom_event

    from ada.src.tools.executor import ExecuteResult

    async for kind, value in executor.run_streaming(tool, target, command_name=command or None):
        if kind in ("out", "err"):
            if value:
                dispatch_custom_event(
                    "tool_output", {"tool": tool, "stream": kind, "text": value}
                )
        elif kind == "end":
            return ExecuteResult(**json.loads(value))
    # Should never reach here — run_streaming always yields "end" or raises.
    return ExecuteResult(tool=tool, command=[], exit_code=-1, error="stream ended without result")


def _summarize_findings(findings: Any) -> str:
    bits = []
    if findings.hosts:
        bits.append(f"{len(findings.hosts)} host(s): " + ", ".join(
            h.hostname or h.address for h in findings.hosts[:5]
        ))
    if findings.vulnerabilities:
        top = sorted(
            findings.vulnerabilities,
            key=lambda v: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(v.severity, 5),
        )[:5]
        bits.append(f"{len(findings.vulnerabilities)} vuln(s): " + ", ".join(
            f"[{v.severity}] {v.title[:50]}" for v in top
        ))
    if findings.endpoints:
        bits.append(f"{len(findings.endpoints)} endpoint(s)")
    if findings.credentials:
        bits.append(f"{len(findings.credentials)} credential(s)")
    return " | ".join(bits)


# ── import_scan ───────────────────────────────────────────────────────

def _make_import_scan(workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    from ada.src.services.git_manager import deliverables_dir

    async def import_scan(path: str, tool_hint: str = "") -> str:
        """Import an existing scan file into the engagement (no scanning).

        Parses an nmap XML, nuclei JSONL, ffuf/whatweb/subfinder JSON, or sqlmap
        log into structured findings and merges them into the attack graph.

        Args:
            path: Path to the scan output file.
            tool_hint: Optional tool name if auto-detection is ambiguous
                (nmap, nuclei, ffuf, whatweb, subfinder, sqlmap).
        """
        from ada.src.tools.parsing import parse_scan_file

        if not Path(path).exists():
            return ToolResult(status="error", summary="scan file not found", error=path).render()

        findings = await parse_scan_file(path, tool_hint=tool_hint or None)
        if not findings.total:
            return ToolResult(
                status="empty",
                summary=f"No findings parsed from {Path(path).name} (unknown format?)",
            ).render()

        added: dict[str, int] = {}
        try:
            from ada.src.services.knowledge_graph import AttackGraph, ingest_findings

            deliverables = str(deliverables_dir(workspace))
            graph = AttackGraph.load_from_workspace(deliverables)
            added = ingest_findings(graph, findings)
            graph.save_to_workspace(deliverables)
        except Exception as exc:
            logger.warning("Failed to persist imported findings: %s", exc)

        _audit_tool_invocation(workspace, {
            "tool": "import_scan", "target": path, "status": "ok", "findings_added": added,
        })
        return ToolResult(
            status="ok",
            summary=f"Imported {Path(path).name}: {_summarize_findings(findings)}",
            findings_added=added,
        ).render()

    return StructuredTool.from_function(
        coroutine=import_scan,
        name="import_scan",
        description=import_scan.__doc__,
    )


# ── cve_lookup ────────────────────────────────────────────────────────

def _make_cve_lookup(_workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    async def cve_lookup(product: str, version: str = "") -> str:
        """Look up known CVEs for a product (and optional version).

        Searches the NVD and flags any CVE that is in the CISA Known Exploited
        Vulnerabilities (KEV) catalog — i.e. actively exploited in the wild.
        """
        import asyncio

        from ada.src.services.cve_intelligence import CISAKEVClient, NVDClient

        keyword = f"{product} {version}".strip()
        try:
            async with NVDClient() as client:
                vulns = await client.search_by_keyword(keyword, results_per_page=15)
        except Exception as exc:
            return ToolResult(status="error", summary="NVD lookup failed", error=str(exc)).render()

        if not vulns:
            return ToolResult(status="empty", summary=f"No CVEs found for '{keyword}'.").render()

        vulns = vulns[:15]
        # Flag KEV (actively exploited) for each CVE.
        kev_flags: list[bool] = []
        try:
            async with CISAKEVClient() as kev:
                kev_flags = await asyncio.gather(
                    *[kev.is_known_exploited(v.cve_id) for v in vulns],
                    return_exceptions=True,
                )
        except Exception:
            kev_flags = [False] * len(vulns)

        lines = [f"Top CVEs for '{keyword}':"]
        for v, flag in zip(vulns, kev_flags):
            score = v.cvss_v3_score if v.cvss_v3_score is not None else v.cvss_v2_score
            score_str = f" CVSS:{score}" if score is not None else ""
            kev_str = " [KEV: actively exploited]" if flag is True else ""
            lines.append(f"- {v.cve_id} [{v.severity}]{score_str}{kev_str}: {v.description[:150]}")
        return ToolResult(status="ok", summary="\n".join(lines)).render()

    return StructuredTool.from_function(
        coroutine=cve_lookup,
        name="cve_lookup",
        description=cve_lookup.__doc__,
    )


# ── mitre_lookup ──────────────────────────────────────────────────────

def _make_mitre_lookup(_workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    async def mitre_lookup(query: str) -> str:
        """Look up MITRE ATT&CK techniques by ID (e.g. T1003) or keyword.

        Returns matching techniques with their tactic and detection guidance.
        """
        from ada.src.services.cve_intelligence import MitreAttackClient

        try:
            client = MitreAttackClient()
            await client.load_enterprise()
        except Exception as exc:
            return ToolResult(status="error", summary="MITRE ATT&CK load failed", error=str(exc)).render()

        q = query.strip()
        results = []
        if q and (q[0] in "Tt") and q[1:].split(".")[0].isdigit():
            tech = client.get_technique(q.upper())
            if tech:
                results = [tech]
        if not results:
            results = client.search_techniques(q)

        if not results:
            return ToolResult(status="empty", summary=f"No ATT&CK techniques matched '{query}'.").render()

        lines = [f"ATT&CK techniques for '{query}':"]
        for t in results[:10]:
            lines.append(f"- {t.technique_id} ({t.tactic}): {t.name}")
            if t.detection:
                lines.append(f"    detection: {t.detection[:200]}")
        return ToolResult(status="ok", summary="\n".join(lines)).render()

    return StructuredTool.from_function(
        coroutine=mitre_lookup,
        name="mitre_lookup",
        description=mitre_lookup.__doc__,
    )


# ── memory_search ─────────────────────────────────────────────────────

def _make_memory_search(workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    engagement = Path(workspace).name

    async def memory_search(query: str) -> str:
        """Recall earlier findings from durable engagement memory.

        Answers natural-language questions ("hosts affected by CVE-2021-44228",
        "anything about exposed admin panels?") across everything discovered so
        far this engagement, using the graph + semantic memory.
        """
        import asyncio

        from ada.src.memory import MemoryStore

        store = MemoryStore()
        try:
            result = await asyncio.to_thread(store.search, query, engagement)
        finally:
            store.close()
        return ToolResult(status="ok", summary=result).render()

    return StructuredTool.from_function(
        coroutine=memory_search,
        name="memory_search",
        description=memory_search.__doc__,
    )


# ── dark-web collection (Tor) ─────────────────────────────────────────

# Indicator-of-compromise patterns for extract_iocs.
_IOC_PATTERNS: dict[str, "re.Pattern[str]"] = {}


def _ioc_patterns() -> dict[str, Any]:
    import re as _re

    if not _IOC_PATTERNS:
        _IOC_PATTERNS.update({
            "onion_v3": _re.compile(r"\b[a-z2-7]{56}\.onion\b", _re.I),
            "cve": _re.compile(r"CVE-\d{4}-\d{4,7}", _re.I),
            "email": _re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
            "ipv4": _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            "btc": _re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b"),
            "sha256": _re.compile(r"\b[A-Fa-f0-9]{64}\b"),
            "md5": _re.compile(r"\b[A-Fa-f0-9]{32}\b"),
        })
    return _IOC_PATTERNS


async def _assert_tor() -> None:
    """Run the anonymity gate; raise RuntimeError if Tor is not verified."""
    from ada.src.tor.verification import TorVerificationError, TorVerificationGate

    try:
        await TorVerificationGate().assert_anonymous()
    except TorVerificationError as exc:
        raise RuntimeError(f"Tor not verified: {exc}") from exc


async def _tor_get(url: str, *, timeout: float = 45.0) -> str:
    """Fetch a URL through the verified Tor SOCKS proxy, returning text.

    Runs the anonymity gate first (hard-block on failure) so a collection tool
    can never silently hit the clearnet.
    """
    from ada.src.tor.verification import tor_socks_url

    await _assert_tor()

    import httpx

    async with httpx.AsyncClient(
        proxy=tor_socks_url(remote_dns=True), timeout=timeout, follow_redirects=True
    ) as client:
        resp = await client.get(url, headers={"User-Agent": "Mozilla/5.0"})
        resp.raise_for_status()
        return resp.text


async def _tor_render(url: str, *, screenshot_path: str | None = None, timeout_ms: int = 60000) -> str:
    """Render a page with headless Playwright (Firefox) over Tor (Mode A).

    For JS-heavy onion sites that a plain HTTP fetch can't capture. Verifies
    anonymity first, routes the browser through the Tor SOCKS proxy, and returns
    the rendered body text (optionally writing a full-page screenshot).
    """
    await _assert_tor()

    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:  # optional 'browser' extra
        raise RuntimeError(
            "Playwright not installed — add the extra: pip install 'ada-operator[browser]' "
            "&& python -m playwright install firefox"
        ) from exc

    from ada.src.tor.verification import tor_socks_url

    # Firefox routes DNS through the SOCKS proxy, so .onion names resolve at Tor.
    proxy = {"server": tor_socks_url(remote_dns=False)}
    async with async_playwright() as pw:
        browser = await pw.firefox.launch(headless=True, proxy=proxy)
        try:
            page = await browser.new_page()
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if screenshot_path:
                with contextlib.suppress(Exception):
                    await page.screenshot(path=screenshot_path, full_page=True)
            return await page.inner_text("body")
        finally:
            await browser.close()


def _make_fetch_onion_page(workspace: str, scope: "Scope | None" = None) -> StructuredTool:
    async def fetch_onion_page(url: str) -> str:
        """Fetch a v3 ``.onion`` page over Tor and return its text.

        Anonymity is verified before the request (hard-block on failure). Only
        56-char v3 onion addresses are accepted; deprecated v2 addresses are
        refused. The raw HTML is saved to scratchpad/ for evidence.
        """
        from ada.src.tools.scope import is_onion_address, is_v3_onion

        if not is_onion_address(url):
            return ToolResult(status="error", summary="not a .onion URL", error=url).render()
        if not is_v3_onion(url):
            return ToolResult(
                status="error", summary="refusing deprecated/invalid onion address (v3 only)",
                error=url,
            ).render()
        if scope is not None and not scope.is_in_scope(url):
            return ToolResult(
                status="error", summary="onion target out of scope",
                error=scope.describe(),
            ).render()

        try:
            html = await _tor_get(url)
        except Exception as exc:
            return ToolResult(status="error", summary="onion fetch failed", error=str(exc)).render()

        raw_path = Path(workspace) / "scratchpad" / f"onion_{int(time.time()*1000)}.html"
        try:
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_path.write_text(html, encoding="utf-8")
        except Exception:
            raw_path = None  # type: ignore[assignment]

        _audit_tool_invocation(workspace, {"tool": "fetch_onion_page", "target": url, "status": "ok"})
        return ToolResult(
            status="ok",
            summary=f"Fetched {url} ({len(html)} bytes)",
            raw_output_path=_agent_path(raw_path, workspace),
        ).render()

    return StructuredTool.from_function(
        coroutine=fetch_onion_page, name="fetch_onion_page",
        description=fetch_onion_page.__doc__,
    )


def _make_render_onion_page(workspace: str, scope: "Scope | None" = None) -> StructuredTool:
    async def render_onion_page(url: str) -> str:
        """Render a v3 ``.onion`` page in a headless browser over Tor (Mode A).

        Use this for JavaScript-heavy onion sites that `fetch_onion_page` can't
        capture. Anonymity is verified first; only in-scope v3 addresses are
        allowed. Saves the rendered text and a full-page screenshot to
        scratchpad/ for evidence. Requires the 'browser' extra (Playwright).
        """
        from ada.src.tools.scope import is_onion_address, is_v3_onion

        if not is_onion_address(url):
            return ToolResult(status="error", summary="not a .onion URL", error=url).render()
        if not is_v3_onion(url):
            return ToolResult(
                status="error", summary="refusing deprecated/invalid onion address (v3 only)",
                error=url,
            ).render()
        if scope is not None and not scope.is_in_scope(url):
            return ToolResult(
                status="error", summary="onion target out of scope", error=scope.describe(),
            ).render()

        stamp = int(time.time() * 1000)
        scratch = Path(workspace) / "scratchpad"
        scratch.mkdir(parents=True, exist_ok=True)
        shot = scratch / f"onion_{stamp}.png"
        try:
            text = await _tor_render(url, screenshot_path=str(shot))
        except Exception as exc:
            return ToolResult(status="error", summary="onion render failed", error=str(exc)).render()

        txt_path = scratch / f"onion_{stamp}.txt"
        with contextlib.suppress(Exception):
            txt_path.write_text(text, encoding="utf-8")

        _audit_tool_invocation(workspace, {"tool": "render_onion_page", "target": url, "status": "ok"})
        return ToolResult(
            status="ok",
            summary=f"Rendered {url} ({len(text)} chars); screenshot {shot.name}",
            raw_output_path=_agent_path(txt_path, workspace),
        ).render()

    return StructuredTool.from_function(
        coroutine=render_onion_page, name="render_onion_page",
        description=render_onion_page.__doc__,
    )


def _make_search_onion(workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    async def search_onion(query: str) -> str:
        """Search the dark web for *query* via the Ahmia index (over Tor).

        Returns candidate v3 ``.onion`` URLs to triage. Read-only intelligence
        collection — does not browse arbitrary sites.
        """
        from urllib.parse import quote

        url = f"https://ahmia.fi/search/?q={quote(query)}"
        try:
            html = await _tor_get(url)
        except Exception as exc:
            return ToolResult(status="error", summary="onion search failed", error=str(exc)).render()

        onions = sorted(set(_ioc_patterns()["onion_v3"].findall(html)))
        if not onions:
            return ToolResult(status="empty", summary=f"No onion results for '{query}'.").render()

        _audit_tool_invocation(workspace, {"tool": "search_onion", "target": query, "status": "ok"})
        lines = [f"Onion results for '{query}':"] + [f"- http://{o}" for o in onions[:25]]
        return ToolResult(status="ok", summary="\n".join(lines)).render()

    return StructuredTool.from_function(
        coroutine=search_onion, name="search_onion", description=search_onion.__doc__,
    )


def _make_extract_iocs(workspace: str, scope: "Scope | None" = None) -> StructuredTool:
    async def extract_iocs(source: str) -> str:
        """Extract IOCs from text, or from a ``.onion`` URL (fetched over Tor).

        Pulls onion addresses, CVEs, emails, IPv4, BTC addresses, and file
        hashes. If *source* looks like a .onion URL it is fetched first.
        """
        from ada.src.tools.scope import is_onion_address, is_v3_onion

        text = source
        if is_onion_address(source):
            if not is_v3_onion(source):
                return ToolResult(status="error", summary="invalid onion (v3 only)", error=source).render()
            if scope is not None and not scope.is_in_scope(source):
                return ToolResult(status="error", summary="onion target out of scope").render()
            try:
                text = await _tor_get(source)
            except Exception as exc:
                return ToolResult(status="error", summary="onion fetch failed", error=str(exc)).render()

        found: dict[str, list[str]] = {}
        for label, pat in _ioc_patterns().items():
            hits = sorted(set(m if isinstance(m, str) else m[0] for m in pat.findall(text)))
            if hits:
                found[label] = hits[:50]

        if not found:
            return ToolResult(status="empty", summary="No IOCs found.").render()

        _audit_tool_invocation(workspace, {"tool": "extract_iocs", "status": "ok",
                                           "counts": {k: len(v) for k, v in found.items()}})
        lines = ["Extracted IOCs:"]
        for label, hits in found.items():
            lines.append(f"- {label} ({len(hits)}): " + ", ".join(hits[:10]))
        return ToolResult(status="ok", summary="\n".join(lines)).render()

    return StructuredTool.from_function(
        coroutine=extract_iocs, name="extract_iocs", description=extract_iocs.__doc__,
    )


# ── read_finding_packets ──────────────────────────────────────────────

def _make_read_finding_packets(workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    from ada.src.services.git_manager import deliverables_dir

    def read_finding_packets() -> str:
        """Read prior agents' Finding Packets (the engagement handover trail).

        Use this at the start of your run to inherit what upstream agents already
        discovered — hosts, vulnerabilities, risk hints, and suggested next steps
        — so you don't re-run tools to gather known information.
        """
        from ada.src.types import read_packets

        packets = read_packets(str(deliverables_dir(workspace)))
        if not packets:
            return ToolResult(status="empty", summary="No Finding Packets yet — you are first.").render()
        rendered = "\n\n".join(p.render() for p in packets[-10:])
        return _truncate(f"[ok] {len(packets)} prior packet(s):\n\n{rendered}")

    return StructuredTool.from_function(
        func=read_finding_packets, name="read_finding_packets",
        description=read_finding_packets.__doc__,
    )


# ── query_attack_graph ────────────────────────────────────────────────

def _make_query_attack_graph(workspace: str, _scope: "Scope | None" = None) -> StructuredTool:
    from ada.src.services.git_manager import deliverables_dir

    def query_attack_graph() -> str:
        """Read the shared attack-graph summary discovered so far this engagement.

        Use this to avoid re-discovering known hosts, services, vulnerabilities,
        and credentials.
        """
        from ada.src.services.knowledge_graph import AttackGraph

        try:
            deliverables = str(deliverables_dir(workspace))
            graph = AttackGraph.load_from_workspace(deliverables)
        except Exception as exc:
            return ToolResult(status="error", summary="could not load attack graph", error=str(exc)).render()

        if graph.stats["hosts"] == 0 and graph.stats["vulnerabilities"] == 0:
            return ToolResult(status="empty", summary="Attack graph is empty — nothing discovered yet.").render()
        return _truncate(graph.summary())

    return StructuredTool.from_function(
        func=query_attack_graph,
        name="query_attack_graph",
        description=query_attack_graph.__doc__,
    )


# ── registry ──────────────────────────────────────────────────────────

TOOL_FACTORIES: dict[str, Callable[..., StructuredTool]] = {
    "run_security_tool": _make_run_security_tool_streaming,
    "import_scan": _make_import_scan,
    "cve_lookup": _make_cve_lookup,
    "mitre_lookup": _make_mitre_lookup,
    "query_attack_graph": _make_query_attack_graph,
    "read_finding_packets": _make_read_finding_packets,
    "memory_search": _make_memory_search,
    # Dark-web collection (routed through the verified Tor sidecar).
    "fetch_onion_page": _make_fetch_onion_page,
    "render_onion_page": _make_render_onion_page,
    "search_onion": _make_search_onion,
    "extract_iocs": _make_extract_iocs,
}


def build_tools(
    tool_names: list[str],
    workspace: str,
    scope: "Scope | None" = None,
    *,
    tor: bool = False,
) -> list[StructuredTool]:
    """Resolve an agent's declared tool names into bound tool instances.

    ``scope`` (when provided) is bound into execution tools so out-of-scope
    targets are refused. ``tor`` puts ``run_security_tool`` into Tor mode (all
    runs route through the verified tor-proxy sidecar). Unknown names are
    skipped with a warning rather than raising, so a new prompt referencing a
    not-yet-implemented tool still runs.
    """
    tools: list[StructuredTool] = []
    for name in tool_names:
        factory = TOOL_FACTORIES.get(name)
        if factory is None:
            logger.warning("Unknown agent tool %r — skipping", name)
            continue
        if name == "run_security_tool":
            tools.append(_make_run_security_tool_streaming(workspace, scope, tor=tor))
        else:
            tools.append(factory(workspace, scope))
    return tools
