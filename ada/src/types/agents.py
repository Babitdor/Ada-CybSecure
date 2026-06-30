"""Agent type definitions.

Mirrors apps/worker/src/types/agents.ts
"""

from dataclasses import dataclass, field
from typing import Callable, Literal


# List of all agents in execution order
ALL_AGENTS: list[str] = [
    "pre-recon",
    "recon",
    "injection-vuln",
    "xss-vuln",
    "auth-vuln",
    "ssrf-vuln",
    "authz-vuln",
    "injection-exploit",
    "xss-exploit",
    "auth-exploit",
    "ssrf-exploit",
    "authz-exploit",
    "report",
]

AgentName = Literal[
    "pre-recon", "recon",
    "injection-vuln", "xss-vuln", "auth-vuln", "ssrf-vuln", "authz-vuln",
    "injection-exploit", "xss-exploit", "auth-exploit", "ssrf-exploit", "authz-exploit",
    "report",
]

PlaywrightSession = Literal["agent1", "agent2", "agent3", "agent4", "agent5"]

AgentValidator = Callable[..., bool]

AgentStatus = Literal["pending", "in_progress", "completed", "failed", "rolled-back"]

PhaseName = Literal["pre-recon", "recon", "vulnerability-analysis", "exploitation", "reporting"]


@dataclass
class AgentDefinition:
    name: str
    display_name: str
    prerequisites: list[str] = field(default_factory=list)
    prompt_template: str = ""
    deliverable_filename: str = ""
    model_tier: str = "medium"  # 'small' | 'medium' | 'large'
    # Standalone-agent extensions (unused by the pipeline AGENTS registry):
    tool_names: list[str] = field(default_factory=list)
    template_vars: list[str] = field(default_factory=list)
    # When True, pause for human approval before each security-tool execution.
    requires_approval: bool = False
    # When True, the agent operates over Tor — its runs route through the
    # verified tor-proxy sidecar (see ToolExecutor tor routing).
    requires_tor: bool = False


VulnType = Literal["injection", "xss", "auth", "ssrf", "authz"]


@dataclass
class ExploitationDecision:
    should_exploit: bool
    should_retry: bool
    vulnerability_count: int
    vuln_type: VulnType


# Agent registry — single source of truth
AGENTS: dict[AgentName, AgentDefinition] = {
    "pre-recon": AgentDefinition(
        name="pre-recon",
        display_name="Pre-recon agent",
        prerequisites=[],
        prompt_template="pre-recon-code",
        deliverable_filename="pre_recon_deliverable.md",
        model_tier="large",
    ),
    "recon": AgentDefinition(
        name="recon",
        display_name="Recon agent",
        prerequisites=["pre-recon"],
        prompt_template="recon",
        deliverable_filename="recon_deliverable.md",
    ),
    "injection-vuln": AgentDefinition(
        name="injection-vuln",
        display_name="Injection vuln agent",
        prerequisites=["recon"],
        prompt_template="vuln-injection",
        deliverable_filename="injection_analysis_deliverable.md",
    ),
    "xss-vuln": AgentDefinition(
        name="xss-vuln",
        display_name="XSS vuln agent",
        prerequisites=["recon"],
        prompt_template="vuln-xss",
        deliverable_filename="xss_analysis_deliverable.md",
    ),
    "auth-vuln": AgentDefinition(
        name="auth-vuln",
        display_name="Auth vuln agent",
        prerequisites=["recon"],
        prompt_template="vuln-auth",
        deliverable_filename="auth_analysis_deliverable.md",
    ),
    "ssrf-vuln": AgentDefinition(
        name="ssrf-vuln",
        display_name="SSRF vuln agent",
        prerequisites=["recon"],
        prompt_template="vuln-ssrf",
        deliverable_filename="ssrf_analysis_deliverable.md",
    ),
    "authz-vuln": AgentDefinition(
        name="authz-vuln",
        display_name="Authz vuln agent",
        prerequisites=["recon"],
        prompt_template="vuln-authz",
        deliverable_filename="authz_analysis_deliverable.md",
    ),
    "injection-exploit": AgentDefinition(
        name="injection-exploit",
        display_name="Injection exploit agent",
        prerequisites=["injection-vuln"],
        prompt_template="exploit-injection",
        deliverable_filename="injection_exploitation_evidence.md",
    ),
    "xss-exploit": AgentDefinition(
        name="xss-exploit",
        display_name="XSS exploit agent",
        prerequisites=["xss-vuln"],
        prompt_template="exploit-xss",
        deliverable_filename="xss_exploitation_evidence.md",
    ),
    "auth-exploit": AgentDefinition(
        name="auth-exploit",
        display_name="Auth exploit agent",
        prerequisites=["auth-vuln"],
        prompt_template="exploit-auth",
        deliverable_filename="auth_exploitation_evidence.md",
    ),
    "ssrf-exploit": AgentDefinition(
        name="ssrf-exploit",
        display_name="SSRF exploit agent",
        prerequisites=["ssrf-vuln"],
        prompt_template="exploit-ssrf",
        deliverable_filename="ssrf_exploitation_evidence.md",
    ),
    "authz-exploit": AgentDefinition(
        name="authz-exploit",
        display_name="Authz exploit agent",
        prerequisites=["authz-vuln"],
        prompt_template="exploit-authz",
        deliverable_filename="authz_exploitation_evidence.md",
    ),
    "report": AgentDefinition(
        name="report",
        display_name="Report agent",
        prerequisites=[
            "injection-exploit", "xss-exploit", "auth-exploit",
            "ssrf-exploit", "authz-exploit",
        ],
        prompt_template="report-executive",
        deliverable_filename="comprehensive_security_assessment_report.md",
    ),
}

# Map agents to their phases (single source of truth)
AGENT_PHASE_MAP: dict[AgentName, PhaseName] = {
    "pre-recon": "pre-recon",
    "recon": "recon",
    "injection-vuln": "vulnerability-analysis",
    "xss-vuln": "vulnerability-analysis",
    "auth-vuln": "vulnerability-analysis",
    "authz-vuln": "vulnerability-analysis",
    "ssrf-vuln": "vulnerability-analysis",
    "injection-exploit": "exploitation",
    "xss-exploit": "exploitation",
    "auth-exploit": "exploitation",
    "authz-exploit": "exploitation",
    "ssrf-exploit": "exploitation",
    "report": "reporting",
}

# Playwright session isolation mapping
PLAYWRIGHT_SESSION_MAPPING: dict[str, PlaywrightSession] = {
    "pre-recon-code": "agent1",
    "recon": "agent2",
    "vuln-injection": "agent1",
    "vuln-xss": "agent2",
    "vuln-auth": "agent3",
    "vuln-ssrf": "agent4",
    "vuln-authz": "agent5",
    "exploit-injection": "agent1",
    "exploit-xss": "agent2",
    "exploit-auth": "agent3",
    "exploit-ssrf": "agent4",
    "exploit-authz": "agent5",
    "report-executive": "agent3",
}


def get_any_agent_definition(name: str) -> "AgentDefinition | None":
    """Look up an agent by name across both registries (pipeline + standalone).

    ``AGENTS`` (pipeline-phase agents) and ``STANDALONE_AGENTS`` (the 15
    specialists) use disjoint key namespaces and stay separate registries —
    this is just a single lookup surface for callers like the TUI's `/agent`
    command that need to search both without caring which one a name lives in.
    Imports ``standalone_agents`` lazily to avoid a circular import (that
    module imports ``AgentDefinition`` from here).
    """
    from ada.src.types.standalone_agents import STANDALONE_AGENTS

    return AGENTS.get(name) or STANDALONE_AGENTS.get(name)


def list_all_agent_names() -> list[str]:
    """All agent names across both registries (pipeline + standalone)."""
    from ada.src.types.standalone_agents import STANDALONE_AGENTS

    return list(AGENTS) + list(STANDALONE_AGENTS)
