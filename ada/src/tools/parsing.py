"""Tool-output parsing layer.

The "Parse" stage of the Execute → Parse → Persist pipeline. Takes an
:class:`~ada.src.tools.executor.ExecuteResult` and normalizes the raw tool
output into graph nodes (``HostNode`` / ``Vulnerability`` / ``EndpointNode`` /
``Credential``) using the existing wrappers in :mod:`ada.src.tools.wrappers`.

Each tool has a normalizer registered in :data:`PARSERS`. Tools without a
parser (naabu, amass, schemathesis, yara) return empty findings — their raw
output is still available on the ExecuteResult for the agent to read.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from ada.src.tools.executor import ExecuteResult
from ada.src.tools.wrappers import (
    FfufWrapper,
    NmapWrapper,
    NucleiWrapper,
    SqlmapWrapper,
    SubfinderWrapper,
    WhatWebWrapper,
)
from ada.src.types.graph import Credential, EndpointNode, HostNode, ServiceNode, Vulnerability

logger = logging.getLogger(__name__)

__all__ = ["Findings", "parse", "PARSERS"]


@dataclass
class Findings:
    """Normalized graph nodes extracted from one tool run."""

    hosts: list[HostNode] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    endpoints: list[EndpointNode] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.hosts) + len(self.vulnerabilities) + len(self.endpoints) + len(self.credentials)

    def counts(self) -> dict[str, int]:
        return {
            "hosts": len(self.hosts),
            "vulnerabilities": len(self.vulnerabilities),
            "endpoints": len(self.endpoints),
            "credentials": len(self.credentials),
        }


# ── per-tool normalizers ──────────────────────────────────────────────


async def _parse_nmap(result: ExecuteResult, target: str) -> Findings:
    if not result.output_file:
        return Findings()
    hosts = await NmapWrapper().parse_file(result.output_file)
    return Findings(hosts=hosts)


async def _parse_subfinder(result: ExecuteResult, target: str) -> Findings:
    if not result.output_file:
        return Findings()
    hosts = await SubfinderWrapper().parse_file(result.output_file)
    return Findings(hosts=hosts)


async def _parse_nuclei(result: ExecuteResult, target: str) -> Findings:
    if not result.output_file:
        return Findings()
    vulns = await NucleiWrapper().parse_file(result.output_file)
    for v in vulns:
        if not v.host:
            v.host = target
        v.discovered_by = v.discovered_by or "nuclei"
    return Findings(vulnerabilities=vulns)


async def _parse_ffuf(result: ExecuteResult, target: str) -> Findings:
    if not result.output_file:
        return Findings()
    hits = await FfufWrapper().parse_file(result.output_file)
    endpoints = [
        EndpointNode(
            url=h.url,
            status_code=h.status,
            content_type=h.content_type,
            metadata={
                "length": h.length,
                "words": h.words,
                "lines": h.lines,
                "redirect_location": h.redirect_location,
                "source": "ffuf",
            },
        )
        for h in hits
    ]
    return Findings(endpoints=endpoints)


async def _parse_whatweb(result: ExecuteResult, target: str) -> Findings:
    if not result.output_file:
        return Findings()
    fingerprints = await WhatWebWrapper().parse_file(result.output_file)
    endpoints = [
        EndpointNode(
            url=fp.url,
            status_code=fp.status_code,
            headers=fp.headers,
            metadata={
                "technologies": fp.technologies,
                "source": "whatweb",
            },
        )
        for fp in fingerprints
    ]
    return Findings(endpoints=endpoints)


async def _parse_sqlmap(result: ExecuteResult, target: str) -> Findings:
    # sqlmap writes findings to stdout (no {output} file).
    wrapper = SqlmapWrapper()
    sql_findings = await wrapper.parse_output(result.stdout or "")
    vulns = wrapper.to_vulnerabilities(sql_findings, host=target)
    for v in vulns:
        v.discovered_by = v.discovered_by or "sqlmap"
    return Findings(vulnerabilities=vulns)


# ── Generic JSON / NDJSON parser ─────────────────────────────────────


async def _parse_json_generic(result: ExecuteResult, target: str) -> Findings:
    """Parse JSON arrays or NDJSON into generic findings."""
    if not result.output_file:
        return Findings()
    import json as _json

    raw = Path(result.output_file).read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return Findings()

    hosts: list[HostNode] = []
    vulns: list[Vulnerability] = []
    endpoints: list[EndpointNode] = []

    def _process_item(item: dict) -> None:
        ip = item.get("ip") or item.get("host") or item.get("address") or item.get("hostname")
        port = item.get("port")
        proto = item.get("protocol")
        if ip and port is not None:
            svc = item.get("service", {})
            if isinstance(svc, str):
                svc = {"name": svc}
            hosts.append(HostNode(
                address=ip,
                hostname=item.get("hostname", ""),
                services=[ServiceNode(
                    port=int(port),
                    protocol=proto or "tcp",
                    service=(svc.get("name") or svc.get("product") or svc.get("service") or "unknown"),
                    product=svc.get("product", ""),
                    version=svc.get("version", ""),
                )],
            ))
        url = item.get("url") or item.get("matched-at")
        if url:
            status = item.get("status") or item.get("status_code")
            endpoints.append(EndpointNode(
                url=url,
                status_code=int(status) if status else None,
                metadata={
                    k: str(item[k]) for k in ("length", "words", "lines", "content-type", "technologies")
                    if k in item
                },
            ))
        cve = item.get("cve_id") or item.get("cve") or item.get("template-id", "")
        if cve and ("cve" in cve.upper() or cve.startswith("CVE")):
            sev = item.get("severity") or item.get("info", {}).get("severity", "info")
            vulns.append(Vulnerability(
                cve=cve,
                title=item.get("name") or item.get("title") or item.get("info", {}).get("name", ""),
                severity=str(sev).lower(),
                host=ip or target,
                description=item.get("description") or item.get("info", {}).get("description", ""),
            ))

    try:
        data = _json.loads(raw)
        if isinstance(data, list):
            for item in data:
                _process_item(item)
        elif isinstance(data, dict):
            # Handle both single objects and wrapped results
            items = data.get("results") or data.get("data") or data.get("findings") or [data]
            if isinstance(items, list):
                for item in items:
                    _process_item(item)
            else:
                _process_item(data)
    except _json.JSONDecodeError:
        # Try NDJSON (one JSON object per line)
        for line in raw.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                _process_item(_json.loads(line))
            except _json.JSONDecodeError:
                continue

    return Findings(hosts=hosts, vulnerabilities=vulns, endpoints=endpoints)


# ── Masscan parser ───────────────────────────────────────────────────


async def _parse_masscan(result: ExecuteResult, target: str) -> Findings:
    """Parse masscan JSON output into HostNodes with open ports."""
    if not result.output_file:
        return Findings()
    import json as _json

    hosts: dict[str, HostNode] = {}
    raw = Path(result.output_file).read_text(encoding="utf-8", errors="replace")

    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = _json.loads(line)
        except _json.JSONDecodeError:
            continue
        ip = obj.get("ip")
        port = obj.get("port")
        proto = obj.get("protocol", "tcp")
        if not ip or port is None:
            continue
        if ip not in hosts:
            hosts[ip] = HostNode(address=ip, hostname=obj.get("hostname", ""))
        hosts[ip].services.append(ServiceNode(
            port=int(port),
            protocol=proto,
            service=obj.get("service", {}).get("name", "unknown"),
        ))

    return Findings(hosts=list(hosts.values()))


# ── Nikto parser ─────────────────────────────────────────────────────


async def _parse_nikto(result: ExecuteResult, target: str) -> Findings:
    """Parse nikto JSON output into Vulnerabilities."""
    if not result.output_file:
        return Findings()
    import json as _json

    raw = Path(result.output_file).read_text(encoding="utf-8", errors="replace")
    vulns: list[Vulnerability] = []

    try:
        data = _json.loads(raw)
    except _json.JSONDecodeError:
        return Findings()

    entries = []
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = data.get("vulnerabilities", data.get("results", [data]))

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        uri = entry.get("uri", "")
        method = entry.get("method", "GET")
        osvdb = entry.get("OSVDB", "")
        description = entry.get("description", "") or entry.get("msg", "")
        sev_raw = entry.get("severity", "medium")
        severity_map = {"0": "info", "1": "low", "2": "medium", "3": "high"}
        sev = severity_map.get(str(sev_raw), "medium")

        vulns.append(Vulnerability(
            cve=osvdb or f"NIKTO-{hash(uri + method) & 0xFFFF:04x}",
            title=f"nikto: {method} {uri}",
            severity=sev,
            host=target,
            description=description,
            discovered_by="nikto",
        ))

    return Findings(vulnerabilities=vulns)


PARSERS = {
    "nmap": _parse_nmap,
    "subfinder": _parse_subfinder,
    "nuclei": _parse_nuclei,
    "ffuf": _parse_ffuf,
    "whatweb": _parse_whatweb,
    "sqlmap": _parse_sqlmap,
    # New parsers — Iteration 4 tools
    "masscan": _parse_masscan,
    "nikto": _parse_nikto,
    # JSON/NDJSON generic — catches structured output from these tools
    "dnsx": _parse_json_generic,
    "httpx": _parse_json_generic,
    "katana": _parse_json_generic,
    "gau": _parse_json_generic,
    "tlsx": _parse_json_generic,
    "trivy": _parse_json_generic,
    "gobuster": _parse_json_generic,
    "dalfox": _parse_json_generic,
    "theHarvester": _parse_json_generic,
    "recon-ng": _parse_json_generic,
    "dnstwist": _parse_json_generic,
    "tshark": _parse_json_generic,
    "prowler": _parse_json_generic,
    "exiftool": _parse_json_generic,
    "searchsploit": _parse_json_generic,
    "volatility3": _parse_json_generic,
    "docker-bench-security": _parse_json_generic,
    "sleuthkit": _parse_json_generic,
    "bloodhound-python": _parse_json_generic,
    "commix": _parse_json_generic,
    "crackmapexec": _parse_json_generic,
}


def detect_scan_tool(path: str) -> str | None:
    """Best-effort detection of which tool produced a scan file."""
    p = Path(path)
    suffix = p.suffix.lower()
    try:
        head = p.read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError:
        return None

    if suffix == ".xml" or "<nmaprun" in head:
        return "nmap"
    if "template-id" in head or "templateID" in head:
        return "nuclei"
    if suffix == ".jsonl":
        return "nuclei"
    if '"results"' in head and ("ffuf" in head.lower() or '"length"' in head):
        return "ffuf"
    if '"plugins"' in head or '"http_status"' in head:
        return "whatweb"
    if '"host"' in head or '"subdomain"' in head:
        return "subfinder"
    if "sqlmap" in head.lower() or "back-end DBMS" in head:
        return "sqlmap"
    return None


async def parse_scan_file(path: str, target: str = "", tool_hint: str | None = None) -> Findings:
    """Parse an *existing* scan file (no execution) into graph findings.

    Reuses the per-tool normalizers by synthesising an :class:`ExecuteResult`.
    """
    tool = tool_hint or detect_scan_tool(path)
    if tool is None:
        logger.warning("Could not detect scan tool for %s; no parser applied", path)
        return Findings()

    if tool == "sqlmap":
        content = Path(path).read_text(encoding="utf-8", errors="replace")
        result = ExecuteResult(tool=tool, command=[], exit_code=0, stdout=content)
    else:
        result = ExecuteResult(tool=tool, command=[], exit_code=0, output_file=path)

    return await parse(result, target or "imported")


async def parse(result: ExecuteResult, target: str) -> Findings:
    """Normalize a tool's output into graph nodes.

    Returns empty :class:`Findings` for tools without a registered parser.
    Parser exceptions are swallowed (logged) so a parse failure never crashes
    the agent — the raw output is still on the ExecuteResult.
    """
    normalizer = PARSERS.get(result.tool)
    if normalizer is None:
        logger.debug("No parser registered for tool %s — raw output only", result.tool)
        return Findings()
    try:
        return await normalizer(result, target)
    except Exception as exc:
        logger.warning("Parsing %s output failed: %s", result.tool, exc)
        return Findings()
