"""Finding Packet — the structured handover document between agents (P6).

Each agent emits a Finding Packet (JSON) into the engagement when it finishes.
The next agent reads accumulated packets as input context instead of re-running
tools. The cumulative source of truth stays the :class:`AttackGraph`; a Finding
Packet is the *message* one agent hands to the next.

Schema mirrors the CyberHarness architecture doc::

    {
      "agent": "reconnaissance",
      "timestamp": "2026-06-15T14:23:01Z",
      "session_id": "red-fox-42",
      "transport": "TOR",
      "phase": "recon",
      "findings": [ ... ],
      "risk_hints": [ ... ],
      "next_agent_suggestion": "web-app-pentesting",
      "confidence": 0.87
    }
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "FindingPacket",
    "packets_dir",
    "write_packet",
    "read_packets",
    "build_packet_from_graph",
]

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Lightweight heuristic for suggesting the next agent given what was found.
_NEXT_AGENT = {
    "reconnaissance": "vulnerability-assessment",
    "vulnerability-assessment": "exploit-chaining",
    "web-app-pentesting": "exploit-chaining",
    "exploit-chaining": "report-generation",
    "cloud-security": "report-generation",
    "dark-web-intel": "report-generation",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@dataclass
class FindingPacket:
    """A single agent → next-agent handover document."""

    agent: str
    session_id: str
    phase: str = ""
    transport: str = "CLEARNET"  # "CLEARNET" | "TOR"
    timestamp: str = field(default_factory=_now)
    findings: list[dict[str, Any]] = field(default_factory=list)
    risk_hints: list[str] = field(default_factory=list)
    next_agent_suggestion: str = ""
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FindingPacket":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def render(self, limit: int = 8) -> str:
        """Compact, model-friendly rendering for the next agent's context."""
        lines = [
            f"### Finding Packet — {self.agent} "
            f"({self.phase or 'n/a'}, transport={self.transport}, "
            f"confidence={self.confidence:.2f})"
        ]
        for f in self.findings[:limit]:
            lines.append(f"- {f.get('summary', f)}")
        if self.risk_hints:
            lines.append("risk hints: " + "; ".join(self.risk_hints[:limit]))
        if self.next_agent_suggestion:
            lines.append(f"suggested next: {self.next_agent_suggestion}")
        return "\n".join(lines)


def packets_dir(deliverables_path: str | Path) -> Path:
    """Directory holding an engagement's Finding Packets."""
    return Path(deliverables_path) / "finding_packets"


def write_packet(deliverables_path: str | Path, packet: FindingPacket) -> Path:
    """Persist a Finding Packet, returning its path."""
    d = packets_dir(deliverables_path)
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{int(time.time()*1000)}_{packet.agent}.json"
    path.write_text(packet.to_json(), encoding="utf-8")
    return path


def read_packets(deliverables_path: str | Path) -> list[FindingPacket]:
    """Load all Finding Packets for an engagement, oldest first."""
    d = packets_dir(deliverables_path)
    if not d.exists():
        return []
    packets: list[FindingPacket] = []
    for p in sorted(d.glob("*.json")):
        try:
            packets.append(FindingPacket.from_dict(json.loads(p.read_text(encoding="utf-8"))))
        except (json.JSONDecodeError, TypeError):
            continue
    return packets


def build_packet_from_graph(
    *,
    agent: str,
    session_id: str,
    graph: Any,
    phase: str = "",
    transport: str = "CLEARNET",
    added: dict[str, int] | None = None,
    confidence: float = 0.7,
) -> FindingPacket:
    """Derive a Finding Packet from the current :class:`AttackGraph` state.

    ``graph`` is duck-typed (uses ``hosts`` / ``vulnerabilities``). ``added``
    is the per-category node delta this agent contributed (for the summary).
    """
    findings: list[dict[str, Any]] = []
    risk_hints: list[str] = []

    for addr, host in list(getattr(graph, "hosts", {}).items())[:20]:
        ports = ", ".join(str(p) for p in getattr(host, "open_ports", [])[:10])
        findings.append({
            "type": "host",
            "host": addr,
            "summary": f"{getattr(host, 'hostname', '') or addr} "
                       f"({getattr(host, 'os', '') or 'unknown OS'}) ports: {ports or 'n/a'}",
        })

    vulns = sorted(
        getattr(graph, "vulnerabilities", {}).values(),
        key=lambda v: _SEV_ORDER.get(getattr(v, "severity", "info"), 5),
    )
    for v in vulns[:20]:
        sev = getattr(v, "severity", "info")
        cve = getattr(v, "cve", "") or ""
        findings.append({
            "type": "vulnerability",
            "host": getattr(v, "host", ""),
            "severity": sev,
            "cve": cve,
            "summary": f"[{sev.upper()}] {getattr(v, 'title', '')} {cve} on {getattr(v, 'host', '')}".strip(),
        })
        if sev in ("critical", "high"):
            risk_hints.append(f"{sev} severity: {getattr(v, 'title', '')} {cve}".strip())

    if added:
        delta = ", ".join(f"{k}+{n}" for k, n in added.items() if n)
        if delta:
            findings.insert(0, {"type": "delta", "summary": f"{agent} added: {delta}"})

    return FindingPacket(
        agent=agent,
        session_id=session_id,
        phase=phase,
        transport=transport,
        findings=findings,
        risk_hints=risk_hints[:10],
        next_agent_suggestion=_NEXT_AGENT.get(agent, ""),
        confidence=confidence,
    )
