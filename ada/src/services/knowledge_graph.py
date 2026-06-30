"""Attack surface knowledge graph — persistent state across an engagement.

Mirrors apps/worker/src/services/knowledge-graph.ts

The AttackGraph is the central data structure that agents read from and
write to during a penetration test engagement. It maintains a living graph
of discovered hosts, services, vulnerabilities, credentials, and exploit
chains, persisted as JSON to the workspace directory.

Usage:
    graph = AttackGraph.load(workspace_path)
    graph.add_host(host_node)
    graph.add_vulnerability(vuln)
    graph.save()

Agents access the graph via GraphMiddleware, which auto-loads at the start
of each agent run and auto-saves on completion.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ada.src.types.graph import (
    ChainStep,
    Credential,
    EndpointNode,
    ExploitChain,
    GraphFilter,
    HostNode,
    MitreTechnique,
    ServiceNode,
    Severity,
    Vulnerability,
)

logger = logging.getLogger(__name__)


__all__ = [
    "AttackGraph",
    "GRAPH_FILENAME",
    "ingest_findings",
]

GRAPH_FILENAME = "attack_graph.json"


@dataclass
class AttackGraph:
    """Persistent attack surface knowledge graph.

    Stores hosts, services, credentials, vulnerabilities, exploit chains,
    and MITRE technique mappings in a single engagement graph. Serialises
    to/from JSON for workspace persistence.

    The graph is the single source of truth for all discovered assets
    and findings across the entire engagement.
    """

    # Core graph data
    hosts: dict[str, HostNode] = field(default_factory=dict)  # address → HostNode
    vulnerabilities: dict[str, Vulnerability] = field(default_factory=dict)  # id → Vulnerability
    credentials: dict[str, Credential] = field(default_factory=dict)  # id → Credential
    chains: list[ExploitChain] = field(default_factory=list)
    techniques: dict[str, MitreTechnique] = field(default_factory=dict)  # technique_id → MitreTechnique
    endpoints: list[EndpointNode] = field(default_factory=list)

    # Metadata
    target: str = ""  # primary target (URL or domain)
    engagement_id: str = ""
    _save_path: Path | None = field(default=None, repr=False)

    # ── Host operations ──────────────────────────────────────────────

    def add_host(self, host: HostNode) -> HostNode:
        """Add or merge a host into the graph.

        If a host with the same address already exists, its services
        and metadata are merged rather than replaced.
        """
        existing = self.hosts.get(host.address)
        if existing:
            # Merge services — avoid duplicates by (port, protocol)
            existing_ports = {(s.port, s.protocol) for s in existing.services}
            for svc in host.services:
                if (svc.port, svc.protocol) not in existing_ports:
                    existing.services.append(svc)
                    existing_ports.add((svc.port, svc.protocol))

            # Merge tags
            existing.tags = list(set(existing.tags + host.tags))

            # Update OS if better info
            if host.os and (not existing.os or existing.os == ""):
                existing.os = host.os

            # Merge metadata
            existing.metadata.update(host.metadata)

            logger.debug("Merged host %s (now %d services)", host.address, len(existing.services))
            return existing

        self.hosts[host.address] = host
        logger.info("Added host %s with %d services", host.address, len(host.services))
        return host

    def get_host(self, address: str) -> HostNode | None:
        """Get a host by address."""
        return self.hosts.get(address)

    def remove_host(self, address: str) -> bool:
        """Remove a host from the graph. Returns True if found and removed."""
        if address in self.hosts:
            del self.hosts[address]
            return True
        return False

    # ── Vulnerability operations ─────────────────────────────────────

    def add_vulnerability(self, vuln: Vulnerability) -> Vulnerability:
        """Add a vulnerability to the graph.

        Also links the vulnerability ID to the affected host's
        vulnerability_ids list.
        """
        self.vulnerabilities[vuln.id] = vuln

        # Link to host
        host = self.hosts.get(vuln.host)
        if host and vuln.id not in host.vulnerability_ids:
            host.vulnerability_ids.append(vuln.id)

        logger.info(
            "Added vulnerability %s (%s) on %s [%s]",
            vuln.id[:8],
            vuln.cve or vuln.title,
            vuln.host,
            vuln.severity,
        )
        return vuln

    def get_vulnerability(self, vuln_id: str) -> Vulnerability | None:
        """Get a vulnerability by ID."""
        return self.vulnerabilities.get(vuln_id)

    def get_vulnerabilities_by_host(self, address: str) -> list[Vulnerability]:
        """Get all vulnerabilities affecting a specific host."""
        return [v for v in self.vulnerabilities.values() if v.host == address]

    def get_vulnerabilities_by_severity(self, severity: Severity) -> list[Vulnerability]:
        """Get all vulnerabilities of a given severity."""
        return [v for v in self.vulnerabilities.values() if v.severity == severity]

    # ── Credential operations ────────────────────────────────────────

    def add_credential(self, cred: Credential) -> Credential:
        """Add a credential to the graph.

        Also links the credential ID to the affected host's
        credential_ids list.
        """
        self.credentials[cred.id] = cred

        # Link to host
        host = self.hosts.get(cred.host)
        if host and cred.id not in host.credential_ids:
            host.credential_ids.append(cred.id)

        logger.info(
            "Added credential %s@%s (%s) from %s",
            cred.username,
            cred.host,
            cred.credential_type,
            cred.source,
        )
        return cred

    def get_credentials_by_host(self, address: str) -> list[Credential]:
        """Get all credentials found on a specific host."""
        return [c for c in self.credentials.values() if c.host == address]

    # ── Chain operations ─────────────────────────────────────────────

    def add_chain(self, chain: ExploitChain) -> ExploitChain:
        """Add an exploit chain to the graph."""
        self.chains.append(chain)
        logger.info(
            "Added exploit chain '%s' (%d hops, risk=%.2f)",
            chain.name,
            chain.hops,
            chain.risk_score,
        )
        return chain

    def build_chain(
        self,
        name: str,
        steps: list[ChainStep],
        impact: str = "",
        compromise_depth: str = "",
        likelihood: float = 0.5,
    ) -> ExploitChain:
        """Build and add a new exploit chain from steps."""
        chain = ExploitChain(
            name=name,
            steps=steps,
            impact=impact,
            compromise_depth=compromise_depth,
            likelihood=likelihood,
        )
        return self.add_chain(chain)

    # ── Technique operations ─────────────────────────────────────────

    def add_technique(self, technique: MitreTechnique) -> MitreTechnique:
        """Add or update a MITRE ATT&CK technique reference."""
        self.techniques[technique.technique_id] = technique
        return technique

    def get_technique(self, technique_id: str) -> MitreTechnique | None:
        """Get a MITRE technique by ID."""
        return self.techniques.get(technique_id)

    # ── Endpoint operations ──────────────────────────────────────────

    def add_endpoint(self, endpoint: EndpointNode) -> EndpointNode:
        """Add a discovered endpoint to the graph."""
        # Avoid duplicate URLs with same method
        for existing in self.endpoints:
            if existing.url == endpoint.url and existing.method == endpoint.method:
                return existing
        self.endpoints.append(endpoint)
        return endpoint

    # ── Query ────────────────────────────────────────────────────────

    def query_vulnerabilities(self, filter: GraphFilter) -> list[Vulnerability]:
        """Query vulnerabilities with flexible filtering.

        All filter fields are AND-ed together. Only non-None fields
        are applied.
        """
        results = list(self.vulnerabilities.values())

        if filter.host:
            results = [v for v in results if v.host == filter.host]
        if filter.severity:
            results = [v for v in results if v.severity == filter.severity]
        if filter.min_cvss is not None:
            results = [v for v in results if v.cvss_score is not None and v.cvss_score >= filter.min_cvss]
        if filter.exploitable_only:
            results = [v for v in results if v.exploitable]
        if filter.cve:
            results = [v for v in results if v.cve == filter.cve]
        if filter.mitre_technique:
            results = [v for v in results if filter.mitre_technique in v.mitre_techniques]
        if filter.tag:
            results = [v for v in results if filter.tag in v.tags]
        if filter.agent:
            results = [v for v in results if v.discovered_by == filter.agent]

        return results

    def query_hosts(self, tag: str | None = None) -> list[HostNode]:
        """Query hosts, optionally filtered by tag."""
        hosts = list(self.hosts.values())
        if tag:
            hosts = [h for h in hosts if tag in h.tags]
        return hosts

    # ── Statistics ───────────────────────────────────────────────────

    @property
    def stats(self) -> dict[str, Any]:
        """Return summary statistics for the graph."""
        severity_counts: dict[str, int] = {}
        for v in self.vulnerabilities.values():
            severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1

        return {
            "hosts": len(self.hosts),
            "services": sum(len(h.services) for h in self.hosts.values()),
            "vulnerabilities": len(self.vulnerabilities),
            "credentials": len(self.credentials),
            "chains": len(self.chains),
            "endpoints": len(self.endpoints),
            "techniques": len(self.techniques),
            "severity_breakdown": severity_counts,
        }

    # ── Summary for agent context injection ──────────────────────────

    def summary(self, max_vulns: int = 20) -> str:
        """Generate a concise text summary for injection into agent prompts.

        This summary is loaded by GraphMiddleware and prepended to the
        agent's context so each agent knows what has been discovered so far.
        """
        s = self.stats
        lines = [
            "## Attack Graph Summary",
            "",
            f"**Target:** {self.target}",
            f"**Hosts:** {s['hosts']} | **Services:** {s['services']} | "
            f"**Vulnerabilities:** {s['vulnerabilities']} | **Credentials:** {s['credentials']}",
            f"**Exploit Chains:** {s['chains']}",
            "",
        ]

        if s["severity_breakdown"]:
            breakdown = " | ".join(f"{k}: {v}" for k, v in sorted(s["severity_breakdown"].items()))
            lines.append(f"**Severity:** {breakdown}")
            lines.append("")

        # List hosts with services
        if self.hosts:
            lines.append("### Discovered Hosts")
            for addr, host in list(self.hosts.items())[:30]:
                svc_list = ", ".join(
                    f"{svc.port}/{svc.protocol} ({svc.fingerprint()})"
                    for svc in host.services[:10]
                )
                lines.append(f"- **{addr}** ({host.os or 'unknown OS'}): {svc_list}")
            if len(self.hosts) > 30:
                lines.append(f"  ... and {len(self.hosts) - 30} more hosts")
            lines.append("")

        # List top vulnerabilities
        if self.vulnerabilities:
            lines.append("### Key Vulnerabilities")
            sorted_vulns = sorted(
                self.vulnerabilities.values(),
                key=lambda v: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(v.severity, 5),
            )
            for vuln in sorted_vulns[:max_vulns]:
                cve_str = f" ({vuln.cve})" if vuln.cve else ""
                cvss_str = f" CVSS:{vuln.cvss_score}" if vuln.cvss_score else ""
                lines.append(
                    f"- [{vuln.severity.upper()}]{cvss_str} {vuln.title}{cve_str} on {vuln.host}"
                )
            if len(sorted_vulns) > max_vulns:
                lines.append(f"  ... and {len(sorted_vulns) - max_vulns} more vulnerabilities")
            lines.append("")

        # List credentials (redacted)
        if self.credentials:
            lines.append("### Discovered Credentials")
            for cred in list(self.credentials.values())[:10]:
                lines.append(
                    f"- {cred.username}:{cred.redacted_value} ({cred.credential_type}) on {cred.host}"
                )
            lines.append("")

        # List chains
        if self.chains:
            lines.append("### Exploit Chains")
            for chain in self.chains:
                lines.append(f"- **{chain.name}** ({chain.hops} hops, risk={chain.risk_score:.2f})")
                for step in chain.steps:
                    lines.append(f"  {step.order}. {step.name} → {step.result}")
            lines.append("")

        return "\n".join(lines)

    # ── Mermaid visualization ────────────────────────────────────────

    def to_mermaid(self) -> str:
        """Generate a Mermaid flowchart of the attack surface.

        Shows hosts as nodes, services as sub-items, and vulnerabilities
        as colored connections.
        """
        lines = ["flowchart TD"]

        # Host nodes
        for addr, host in self.hosts.items():
            safe_id = addr.replace(".", "_").replace(":", "_")
            svc_list = "<br>".join(f"{s.port}/{s.protocol} {s.service}" for s in host.services[:5])
            lines.append(f'    {safe_id}["{addr}<br>{svc_list}"]')

        # Vulnerability edges
        for vuln in self.vulnerabilities.values():
            if vuln.host:
                host_id = vuln.host.replace(".", "_").replace(":", "_")
                vuln_id = f"vuln_{vuln.id[:8]}"
                severity_style = {
                    "critical": ":::critical",
                    "high": ":::high",
                    "medium": ":::medium",
                    "low": ":::low",
                }.get(vuln.severity, "")
                label = vuln.cve or vuln.title[:30]
                lines.append(f'    {host_id} --> |"{label}"| {vuln_id}["{vuln.title[:40]}"{severity_style}]')

        # Chain edges
        for chain in self.chains:
            for step in chain.steps:
                src = step.host.replace(".", "_").replace(":", "_") if step.order == 1 else f"step_{chain.id[:6]}_{step.order - 1}"
                dst = f"step_{chain.id[:6]}_{step.order}"
                lines.append(f'    {src} -->|"{step.name}"| {dst}["{step.result[:40]}"]')

        # Style definitions
        lines.append("    classDef critical fill:#ff0000,color:#fff")
        lines.append("    classDef high fill:#ff6600,color:#fff")
        lines.append("    classDef medium fill:#ffcc00,color:#000")
        lines.append("    classDef low fill:#00cc00,color:#fff")

        return "\n".join(lines)

    # ── Serialisation ────────────────────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        """Serialise the graph to a plain dict for JSON export."""
        return {
            "target": self.target,
            "engagement_id": self.engagement_id,
            "stats": self.stats,
            "hosts": {addr: asdict(h) for addr, h in self.hosts.items()},
            "vulnerabilities": {vid: asdict(v) for vid, v in self.vulnerabilities.items()},
            "credentials": {cid: asdict(c) for cid, c in self.credentials.items()},
            "chains": [asdict(c) for c in self.chains],
            "techniques": {tid: asdict(t) for tid, t in self.techniques.items()},
            "endpoints": [asdict(e) for e in self.endpoints],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackGraph:
        """Deserialise a graph from a plain dict (loaded from JSON)."""
        graph = cls(
            target=data.get("target", ""),
            engagement_id=data.get("engagement_id", ""),
        )

        # Reconstruct hosts
        for addr, host_data in data.get("hosts", {}).items():
            services = [ServiceNode(**s) for s in host_data.pop("services", [])]
            host = HostNode(**{**host_data, "services": services})
            graph.hosts[addr] = host

        # Reconstruct vulnerabilities
        for vid, vuln_data in data.get("vulnerabilities", {}).items():
            graph.vulnerabilities[vid] = Vulnerability(**vuln_data)

        # Reconstruct credentials
        for cid, cred_data in data.get("credentials", {}).items():
            graph.credentials[cid] = Credential(**cred_data)

        # Reconstruct chains
        for chain_data in data.get("chains", []):
            steps = [ChainStep(**s) for s in chain_data.pop("steps", [])]
            graph.chains.append(ExploitChain(**{**chain_data, "steps": steps}))

        # Reconstruct techniques
        for tid, tech_data in data.get("techniques", {}).items():
            graph.techniques[tid] = MitreTechnique(**tech_data)

        # Reconstruct endpoints
        for ep_data in data.get("endpoints", []):
            graph.endpoints.append(EndpointNode(**ep_data))

        return graph

    def save(self, path: Path | str | None = None) -> Path:
        """Save the graph to a JSON file.

        Args:
            path: File path to save to. If None, uses the path from
                  the last load() call or raises ValueError.

        Returns:
            The path the graph was saved to.
        """
        if path is None:
            path = self._save_path
        if path is None:
            raise ValueError("No save path specified and graph was not loaded from a file")

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        data = self.to_dict()
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        logger.info("Saved attack graph to %s (%s)", path, self._compact_stats())
        return path

    @classmethod
    def load(cls, path: Path | str) -> AttackGraph:
        """Load a graph from a JSON file.

        If the file doesn't exist, returns an empty graph with the
        save path set so that .save() knows where to write.
        """
        path = Path(path)
        if not path.exists():
            logger.info("No existing graph at %s — starting fresh", path)
            graph = cls()
            graph._save_path = path
            return graph

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            graph = cls.from_dict(data)
            graph._save_path = path
            logger.info("Loaded attack graph from %s (%s)", path, graph._compact_stats())
            return graph
        except (json.JSONDecodeError, TypeError, KeyError) as e:
            logger.warning("Failed to parse graph at %s: %s — starting fresh", path, e)
            graph = cls()
            graph._save_path = path
            return graph

    def _compact_stats(self) -> str:
        """One-line stats string for log messages."""
        s = self.stats
        return (
            f"{s['hosts']}H {s['services']}S {s['vulnerabilities']}V "
            f"{s['credentials']}C {s['chains']}Ch"
        )

    @classmethod
    def load_from_workspace(cls, deliverables_path: str) -> AttackGraph:
        """Load a graph from the standard workspace location.

        Convenience method that constructs the standard path:
        {deliverables_path}/attack_graph.json
        """
        path = Path(deliverables_path) / GRAPH_FILENAME
        return cls.load(path)

    def save_to_workspace(self, deliverables_path: str) -> Path:
        """Save the graph to the standard workspace location."""
        path = Path(deliverables_path) / GRAPH_FILENAME
        return self.save(path)


def ingest_findings(graph: "AttackGraph", findings: Any) -> dict[str, int]:
    """Merge parsed tool findings into the attack graph.

    ``findings`` is a :class:`ada.src.tools.parsing.Findings` (duck-typed:
    any object exposing ``hosts`` / ``vulnerabilities`` / ``endpoints`` /
    ``credentials`` lists). Reuses the graph's ``add_*`` merge logic. The
    caller is responsible for persisting via ``graph.save*``.

    Returns a count of nodes added per category.
    """
    for host in getattr(findings, "hosts", []) or []:
        graph.add_host(host)
    for vuln in getattr(findings, "vulnerabilities", []) or []:
        graph.add_vulnerability(vuln)
    for endpoint in getattr(findings, "endpoints", []) or []:
        graph.add_endpoint(endpoint)
    for cred in getattr(findings, "credentials", []) or []:
        graph.add_credential(cred)

    return {
        "hosts": len(getattr(findings, "hosts", []) or []),
        "vulnerabilities": len(getattr(findings, "vulnerabilities", []) or []),
        "endpoints": len(getattr(findings, "endpoints", []) or []),
        "credentials": len(getattr(findings, "credentials", []) or []),
    }
