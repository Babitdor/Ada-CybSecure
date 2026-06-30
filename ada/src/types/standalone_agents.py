"""Standalone security-agent registry.

PRD_1 describes a broad "AI Security Operator" made up of 13 specialist agents.
Each one exists as a self-contained prompt under ``ada/src/prompts/agents/*.txt``.

This module makes those prompts *invokable*: it maps each agent to its prompt
template, the deliverable it should produce, a model tier, and the set of tools it
is granted (resolved by ``ada.src.tools.agent_tools.build_tools``).

It is intentionally kept separate from the pipeline registry in
``ada.src.types.agents.AGENTS`` so the existing 5-phase web-pentest flow is untouched.
"""

from typing import Literal

from ada.src.types.agents import AgentDefinition

__all__ = [
    "StandaloneAgentName",
    "STANDALONE_AGENTS",
    "list_standalone_agents",
    "get_standalone_agent",
]


StandaloneAgentName = Literal[
    "reconnaissance",
    "vulnerability-assessment",
    "web-app-pentesting",
    "security-research",
    "threat-hunting",
    "incident-response",
    "malware-analysis",
    "active-directory",
    "cloud-security",
    "detection-engineering",
    "exploit-chaining",
    "report-generation",
    "continuous-monitoring",
    "dark-web-intel",
    "circuit-manager",
]


def _agent(
    name: str,
    display_name: str,
    deliverable: str,
    *,
    model_tier: str = "large",
    tools: list[str] | None = None,
    template_vars: list[str] | None = None,
    requires_approval: bool = False,
    requires_tor: bool = False,
) -> AgentDefinition:
    """Build an AgentDefinition whose prompt lives at prompts/agents/<name>.txt."""
    return AgentDefinition(
        name=name,
        display_name=display_name,
        prompt_template=f"agents/{name}",
        deliverable_filename=deliverable,
        model_tier=model_tier,
        tool_names=tools or [],
        template_vars=template_vars or [],
        requires_approval=requires_approval,
        requires_tor=requires_tor,
    )


# Single source of truth for the standalone agents.
STANDALONE_AGENTS: dict[str, AgentDefinition] = {
    "reconnaissance": _agent(
        "reconnaissance",
        "Reconnaissance Agent",
        "reconnaissance_findings.json",
        tools=["run_security_tool", "query_attack_graph"],
        template_vars=["target_domain", "target_asn", "target_cidr"],
    ),
    "vulnerability-assessment": _agent(
        "vulnerability-assessment",
        "Vulnerability Assessment Agent",
        "vulnerability_assessment.json",
        tools=["run_security_tool", "cve_lookup", "query_attack_graph", "read_finding_packets"],
    ),
    "web-app-pentesting": _agent(
        "web-app-pentesting",
        "Web Application Pentesting Agent",
        "web_app_findings.json",
        tools=["run_security_tool", "query_attack_graph", "read_finding_packets"],
        requires_approval=True,  # can run active/intrusive tooling (e.g. sqlmap)
    ),
    "security-research": _agent(
        "security-research",
        "Security Research Agent",
        "security_research.md",
        tools=["run_security_tool", "cve_lookup", "mitre_lookup"],
    ),
    "threat-hunting": _agent(
        "threat-hunting",
        "Threat Hunting Agent",
        "threat_hunting_findings.json",
        tools=["run_security_tool", "mitre_lookup", "query_attack_graph"],
    ),
    "incident-response": _agent(
        "incident-response",
        "Incident Response Agent",
        "incident_response_report.md",
        tools=["run_security_tool", "mitre_lookup", "query_attack_graph"],
    ),
    "malware-analysis": _agent(
        "malware-analysis",
        "Malware Analysis Agent",
        "malware_analysis_report.md",
        tools=["run_security_tool", "mitre_lookup"],
    ),
    "active-directory": _agent(
        "active-directory",
        "Active Directory Agent",
        "active_directory_paths.json",
        tools=["run_security_tool", "query_attack_graph", "mitre_lookup"],
    ),
    "cloud-security": _agent(
        "cloud-security",
        "Cloud Security Agent",
        "cloud_security_findings.json",
        tools=["run_security_tool", "query_attack_graph"],
    ),
    "detection-engineering": _agent(
        "detection-engineering",
        "Detection Engineering Agent",
        "detection_rules.md",
        tools=["run_security_tool", "mitre_lookup"],
    ),
    "exploit-chaining": _agent(
        "exploit-chaining",
        "Exploit Chaining Agent",
        "exploit_chains.json",
        tools=["run_security_tool", "query_attack_graph", "cve_lookup", "mitre_lookup",
               "read_finding_packets"],
        requires_approval=True,  # plans/validates active exploitation
    ),
    "report-generation": _agent(
        "report-generation",
        "Report Generation Agent",
        "security_assessment_report.md",
        tools=["run_security_tool", "query_attack_graph", "read_finding_packets"],
    ),
    "continuous-monitoring": _agent(
        "continuous-monitoring",
        "Continuous Monitoring Agent",
        "monitoring_alerts.json",
        tools=["run_security_tool", "cve_lookup", "query_attack_graph"],
    ),
    "dark-web-intel": _agent(
        "dark-web-intel",
        "Dark Web Intelligence Agent",
        "dark_web_intel.json",
        tools=["search_onion", "fetch_onion_page", "render_onion_page", "extract_iocs",
               "query_attack_graph"],
        requires_tor=True,
    ),
    "circuit-manager": _agent(
        "circuit-manager",
        "Tor Circuit Manager",
        "tor_circuit_status.json",
        tools=["query_attack_graph"],
        requires_tor=True,
    ),
}


def list_standalone_agents() -> list[str]:
    """Return the registered standalone agent names, in registry order."""
    return list(STANDALONE_AGENTS.keys())


def get_standalone_agent(name: str) -> AgentDefinition:
    """Look up a standalone agent definition, raising KeyError if unknown."""
    if name not in STANDALONE_AGENTS:
        raise KeyError(
            f"Unknown standalone agent: {name!r}. "
            f"Available: {', '.join(STANDALONE_AGENTS)}"
        )
    return STANDALONE_AGENTS[name]
