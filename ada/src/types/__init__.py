"""Type definitions — consolidated from deleted single-file modules."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Generic, Literal, TypeVar

from .agents import (
    ALL_AGENTS,
    AGENT_PHASE_MAP,
    AgentDefinition,
    AgentName,
    AgentStatus,
    AgentValidator,
    ExploitationDecision,
    PhaseName,
    PlaywrightSession,
    VulnType,
)
from .graph import (
    ChainStep,
    Credential,
    EndpointNode,
    ExploitChain,
    GraphFilter,
    HostNode,
    MitreTechnique,
    ServiceNode,
    Vulnerability,
)
from .standalone_agents import (
    STANDALONE_AGENTS,
    StandaloneAgentName,
    get_standalone_agent,
    list_standalone_agents,
)

__all__ = [
    # agents
    "ALL_AGENTS", "AgentDefinition", "AgentName", "AgentStatus", "AgentValidator",
    "PlaywrightSession", "VulnType", "ExploitationDecision", "AGENT_PHASE_MAP", "PhaseName",
    # graph
    "HostNode", "ServiceNode", "Vulnerability", "Credential", "ExploitChain",
    "ChainStep", "MitreTechnique", "EndpointNode", "GraphFilter",
    # standalone
    "STANDALONE_AGENTS", "StandaloneAgentName", "get_standalone_agent", "list_standalone_agents",
    # config
    "Rule", "Rules", "Authentication", "Credentials", "SuccessCondition",
    "LoginType", "Config", "DistributedConfig", "PipelineConfig", "RetryPreset",
    "ProviderConfig", "ContainerConfig",
    # errors
    "PentestErrorType", "PentestErrorContext", "PentestError",
    # metrics
    "AgentMetrics",
    # audit
    "SessionMetadata", "AgentEndResult",
    # finding packet
    "FindingPacket", "packets_dir", "write_packet", "read_packets", "build_packet_from_graph",
]

# ── Config types ────────────────────────────────────────────────────────

LoginType = Literal["form", "sso", "api", "basic"]
RuleType = Literal["path", "subdomain", "domain", "method", "header", "parameter"]
RetryPreset = Literal["default", "subscription"]


@dataclass
class Rule:
    description: str
    type: RuleType
    url_path: str


@dataclass
class Rules:
    avoid: list[Rule] = field(default_factory=list)
    focus: list[Rule] = field(default_factory=list)


@dataclass
class SuccessCondition:
    type: Literal["url_contains", "element_present", "url_equals_exactly", "text_contains"]
    value: str


@dataclass
class Credentials:
    username: str
    password: str
    totp_secret: str | None = None


@dataclass
class Authentication:
    login_type: LoginType
    login_url: str
    credentials: Credentials
    login_flow: list[str] = field(default_factory=list)
    success_condition: SuccessCondition | None = None


@dataclass
class PipelineConfig:
    retry_preset: RetryPreset = "default"
    max_concurrent_pipelines: int | None = None


@dataclass
class Config:
    description: str = ""
    rules: Rules | None = None
    authentication: Authentication | None = None
    pipeline: PipelineConfig | None = None


@dataclass
class ProviderConfig:
    name: str = ""
    api_key: str = ""
    base_url: str = ""


@dataclass
class ContainerConfig:
    image: str = ""
    network: str = ""
    workspace_root: str = ""
    host_workspace_root: str = ""


@dataclass
class DistributedConfig:
    description: str = ""
    avoid: list[Rule] = field(default_factory=list)
    focus: list[Rule] = field(default_factory=list)
    authentication: Authentication | None = None
    pipeline: PipelineConfig | None = None
    provider: ProviderConfig | None = None
    container: ContainerConfig | None = None


# ── Error types ─────────────────────────────────────────────────────────

PentestErrorType = Literal[
    "config", "network", "tool", "prompt",
    "filesystem", "validation", "billing", "unknown",
]

PentestErrorContext = dict[str, Any]

# Error codes as plain strings
CONFIG_NOT_FOUND = "CONFIG_NOT_FOUND"
CONFIG_VALIDATION_FAILED = "CONFIG_VALIDATION_FAILED"
CONFIG_PARSE_ERROR = "CONFIG_PARSE_ERROR"
AGENT_EXECUTION_FAILED = "AGENT_EXECUTION_FAILED"
OUTPUT_VALIDATION_FAILED = "OUTPUT_VALIDATION_FAILED"
API_RATE_LIMITED = "API_RATE_LIMITED"
SPENDING_CAP_REACHED = "SPENDING_CAP_REACHED"
INSUFFICIENT_CREDITS = "INSUFFICIENT_CREDITS"
GIT_CHECKPOINT_FAILED = "GIT_CHECKPOINT_FAILED"
GIT_ROLLBACK_FAILED = "GIT_ROLLBACK_FAILED"
PROMPT_LOAD_FAILED = "PROMPT_LOAD_FAILED"
DELIVERABLE_NOT_FOUND = "DELIVERABLE_NOT_FOUND"
REPO_NOT_FOUND = "REPO_NOT_FOUND"
TARGET_UNREACHABLE = "TARGET_UNREACHABLE"
AUTH_FAILED = "AUTH_FAILED"
BILLING_ERROR = "BILLING_ERROR"


class PentestError(Exception):
    """Domain-level error with classification metadata."""

    def __init__(
        self,
        message: str,
        error_type: PentestErrorType = "unknown",
        retryable: bool = False,
        context: PentestErrorContext | None = None,
        code: str | None = None,
    ):
        super().__init__(message)
        self.error_type = error_type
        self.retryable = retryable
        self.context = context or {}
        self.code = code

    def __str__(self) -> str:
        return f"[{self.error_type}] {self.args[0]} (retryable={self.retryable})"


@dataclass
class LogEntry:
    timestamp: str
    context: str
    error_name: str
    error_message: str
    error_type: PentestErrorType
    retryable: bool
    stack: str | None = None


# ── Metrics ─────────────────────────────────────────────────────────────


@dataclass
class AgentMetrics:
    duration_ms: int
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    num_turns: int | None = None
    model: str | None = None


# ── Audit ────────────────────────────────────────────────────────────────


@dataclass
class SessionMetadata:
    """Cross-cutting session metadata used by services and audit."""
    id: str
    web_url: str
    repo_path: str | None = None
    output_path: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentEndResult:
    """Result data passed to audit system when an agent execution ends."""
    attempt_number: int
    duration_ms: int
    cost_usd: float
    success: bool
    model: str | None = None
    error: str | None = None
    checkpoint: str | None = None
    is_final_attempt: bool | None = None


# ── Finding Packet ──────────────────────────────────────────────────────

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_NEXT_AGENT = {
    "reconnaissance": "vulnerability-assessment",
    "vulnerability-assessment": "exploit-chaining",
    "web-app-pentesting": "exploit-chaining",
    "exploit-chaining": "report-generation",
    "cloud-security": "report-generation",
    "dark-web-intel": "report-generation",
}


@dataclass
class FindingPacket:
    """Structured handover document between agents."""
    agent: str
    timestamp: str
    session_id: str
    transport: str
    phase: str
    findings: list[dict] = field(default_factory=list)
    risk_hints: list[str] = field(default_factory=list)
    next_agent_suggestion: str = ""
    confidence: float = 0.0


def packets_dir(workspace: str) -> Path:
    return Path(workspace) / "deliverables" / "packets"


def write_packet(packet: FindingPacket, workspace: str) -> Path:
    p = packets_dir(workspace)
    p.mkdir(parents=True, exist_ok=True)
    safe_ts = packet.timestamp.replace(":", "-")  # Windows-safe filename
    path = p / f"{packet.agent}_{safe_ts}.json"
    path.write_text(json.dumps(asdict(packet), indent=2), encoding="utf-8")
    return path


def read_packets(workspace: str) -> list[FindingPacket]:
    p = packets_dir(workspace)
    if not p.exists():
        return []
    result = []
    for f in sorted(p.iterdir()):
        if f.suffix == ".json":
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                result.append(FindingPacket(**data))
            except Exception:
                continue
    return result


def build_packet_from_graph(graph, agent_name: str, session_id: str, transport: str) -> FindingPacket:
    vulns = list(getattr(graph, "vulnerabilities", {}).values())
    findings = []
    risk_hints = []
    for v in vulns:
        entry = {
            "id": getattr(v, "id", ""),
            "title": getattr(v, "title", ""),
            "severity": getattr(v, "severity", "info"),
            "host": getattr(v, "host", ""),
            "cve": getattr(v, "cve", ""),
        }
        findings.append(entry)
        sev = getattr(v, "severity", "info")
        if sev in ("critical", "high"):
            risk_hints.append(f"{sev.upper()}: {getattr(v, 'title', '')} on {getattr(v, 'host', '')}")

    next_agent = _NEXT_AGENT.get(agent_name, "report-generation")
    return FindingPacket(
        agent=agent_name,
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        session_id=session_id,
        transport=transport,
        phase="recon",
        findings=findings,
        risk_hints=risk_hints,
        next_agent_suggestion=next_agent,
        confidence=0.85 if findings else 0.0,
    )
