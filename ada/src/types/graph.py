"""Graph node type definitions for Shannon's attack surface knowledge graph.

Mirrors apps/worker/src/types/graph.ts

These dataclasses represent nodes in the attack surface graph that Shannon
constructs during a penetration test. Tool wrappers parse raw tool output
into these structured types, and the AttackGraph service maintains a
persistent, queryable graph across the entire engagement.

Node types:
  - HostNode: discovered hosts with services and OS info
  - ServiceNode: network services (port, protocol, version)
  - Vulnerability: discovered vulnerabilities (CVE or custom)
  - Credential: harvested credentials (password, hash, token, key)
  - ExploitChain: multi-hop attack paths
  - ChainStep: individual step in an exploit chain
  - MitreTechnique: MITRE ATT&CK technique reference
  - EndpointNode: HTTP endpoints discovered via crawling/fuzzing
  - GraphFilter: query filter for graph lookups
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


__all__ = [
    "HostNode",
    "ServiceNode",
    "Vulnerability",
    "Credential",
    "ExploitChain",
    "ChainStep",
    "MitreTechnique",
    "EndpointNode",
    "GraphFilter",
    "Severity",
    "CredentialType",
]


Severity = Literal["critical", "high", "medium", "low", "info"]
CredentialType = Literal["password", "hash", "token", "key", "certificate", "cookie"]


def _now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _uuid() -> str:
    """Generate a random UUID string."""
    return str(uuid.uuid4())


@dataclass
class ServiceNode:
    """A network service discovered on a host.

    Represents a listening port with optional protocol, service name,
    version string, and banner grab.
    """

    port: int
    protocol: str = "tcp"  # tcp | udp | sctp
    service: str = "unknown"
    product: str = ""  # e.g. "Apache httpd", "OpenSSH"
    version: str = ""  # e.g. "2.4.51", "8.9p1"
    extra_info: str = ""  # CPE, OS info, etc.
    state: str = "open"  # open | closed | filtered
    banner: str = ""
    scripts: dict[str, str] = field(default_factory=dict)  # NSE script results

    def fingerprint(self) -> str:
        """Return a human-readable service fingerprint, e.g. 'Apache httpd/2.4.49'."""
        if self.product and self.version:
            return f"{self.product}/{self.version}"
        if self.product:
            return self.product
        if self.service and self.version:
            return f"{self.service}/{self.version}"
        return self.service


@dataclass
class HostNode:
    """A host (IP or domain) discovered during reconnaissance.

    Aggregates services, OS information, tags, and references
    to vulnerabilities and credentials found on this host.
    """

    address: str  # IP address or hostname
    hostname: str = ""  # resolved hostname
    os: str = ""  # detected OS
    os_accuracy: int | None = None  # 0–100
    status: str = "up"  # up | down
    services: list[ServiceNode] = field(default_factory=list)
    vulnerability_ids: list[str] = field(default_factory=list)  # vuln UUIDs
    credential_ids: list[str] = field(default_factory=list)  # credential UUIDs
    tags: list[str] = field(default_factory=list)  # e.g. "web-server", "domain-controller"
    discovered_at: str = field(default_factory=_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def open_ports(self) -> list[int]:
        """Return list of open ports."""
        return [s.port for s in self.services if s.state == "open"]


@dataclass
class Vulnerability:
    """A discovered vulnerability, either a known CVE or a custom finding.

    Tracks severity, confidence, exploitability, and links to the
    host/service where it was found, along with evidence and MITRE mappings.
    """

    id: str = field(default_factory=_uuid)
    cve: str | None = None  # e.g. "CVE-2021-41773"
    title: str = ""
    description: str = ""
    severity: Severity = "medium"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    host: str = ""  # host address
    service: str | None = None  # service fingerprint
    port: int | None = None
    url: str = ""  # affected URL, if applicable
    evidence: str = ""  # raw evidence (tool output, PoC, etc.)
    confidence: float = 0.5  # 0.0 – 1.0
    exploitable: bool = False
    exploit_available: bool = False
    exploit_reference: str | None = None  # ExploitDB URL, PoC link
    mitre_techniques: list[str] = field(default_factory=list)  # e.g. ["T1190"]
    cwe: str | None = None  # e.g. "CWE-22"
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    discovered_at: str = field(default_factory=_now_iso)
    discovered_by: str = ""  # agent name
    metadata: dict[str, Any] = field(default_factory=dict)

    # CISA KEV enrichment
    in_kev: bool = False  # Is this CVE in the CISA Known Exploited Vulns catalog?
    kev_due_date: str | None = None


@dataclass
class Credential:
    """A discovered credential.

    Stores username, credential type, value (redacted in reports),
    and provenance (which host/agent found it).
    """

    id: str = field(default_factory=_uuid)
    username: str = ""
    credential_type: CredentialType = "password"
    value: str = ""  # actual credential value — REDACTED in reports
    domain: str | None = None  # AD domain
    source: str = ""  # how it was discovered (e.g. "sqlmap extraction")
    service: str = ""  # service it applies to
    host: str = ""  # host where credential was found
    valid: bool | None = None  # None = untested, True = confirmed working
    discovered_at: str = field(default_factory=_now_iso)
    discovered_by: str = ""  # agent name
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def redacted_value(self) -> str:
        """Return a redacted version of the credential for reports."""
        if not self.value:
            return "***"
        if len(self.value) <= 4:
            return "***"
        return self.value[:2] + "*" * (len(self.value) - 4) + self.value[-2:]


@dataclass
class ChainStep:
    """A single step in a multi-hop exploit chain.

    Each step references a host, vulnerability/technique, the action
    taken, and what prerequisites must succeed first.
    """

    order: int
    name: str
    host: str
    technique: str  # MITRE technique ID or custom label
    vulnerability: str  # CVE ID or custom vulnerability description
    action: str  # what the attacker does
    result: str  # what the attacker gains
    prerequisites: list[int] = field(default_factory=list)  # order numbers that must succeed
    tool: str | None = None  # tool used (nmap, sqlmap, etc.)
    evidence: str | None = None  # raw evidence


@dataclass
class ExploitChain:
    """A multi-hop attack path from initial access to objective.

    Chains connect individual vulnerabilities into a complete
    exploitation narrative, scored by likelihood and impact.
    """

    id: str = field(default_factory=_uuid)
    name: str = ""  # e.g. "External Web Server → Domain Admin"
    steps: list[ChainStep] = field(default_factory=list)
    impact: str = ""  # e.g. "Full domain compromise"
    compromise_depth: str = ""  # e.g. "domain_admin", "root", "user"
    affected_assets: int = 0
    likelihood: float = 0.0  # 0.0 – 1.0
    effort: str = "medium"  # low | medium | high
    created_at: str = field(default_factory=_now_iso)

    @property
    def hops(self) -> int:
        """Return the number of hops in this chain."""
        return len(self.steps)

    @property
    def risk_score(self) -> float:
        """Combined risk score: likelihood × impact weight."""
        depth_weights = {
            "domain_admin": 1.0,
            "root": 0.9,
            "admin": 0.8,
            "user": 0.5,
            "service": 0.3,
        }
        impact_weight = depth_weights.get(self.compromise_depth, 0.5)
        return self.likelihood * impact_weight


@dataclass
class MitreTechnique:
    """A reference to a MITRE ATT&CK technique.

    Used for mapping findings to the ATT&CK framework.
    """

    technique_id: str  # e.g. "T1003.001"
    name: str = ""
    tactic: str = ""  # e.g. "Credential Access"
    description: str = ""
    platforms: list[str] = field(default_factory=list)  # Windows, Linux, macOS
    data_sources: list[str] = field(default_factory=list)
    detection: str = ""
    mitigations: list[str] = field(default_factory=list)
    url: str = ""


@dataclass
class EndpointNode:
    """An HTTP endpoint discovered via crawling or fuzzing."""

    url: str
    method: str = "GET"
    status_code: int = 0
    content_type: str = ""
    parameters: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphFilter:
    """Filter for querying the attack graph.

    All fields are optional — only non-None fields are applied as
    AND conditions when filtering nodes.
    """

    host: str | None = None
    severity: Severity | None = None
    min_cvss: float | None = None
    exploitable_only: bool = False
    cve: str | None = None
    mitre_technique: str | None = None
    tag: str | None = None
    agent: str | None = None
