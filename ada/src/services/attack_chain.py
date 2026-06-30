"""Multi-step attack chain generation with probability scoring.

Extracted and adapted from HexStrike AI v6.0's AttackChain and
IntelligentDecisionEngine.create_attack_chain().

Generates ordered sequences of tool steps (recon → vuln scan → exploit)
with compound success probabilities, estimated time, and risk level.

Usage::

    generator = AttackChainGenerator()
    chain = generator.generate_chain("https://example.com", objective="quick")
    print(f"{chain.hops} steps, {chain.success_probability:.0%} success probability")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from ada.src.tools.decision_engine import DecisionEngine, TargetType

logger = logging.getLogger(__name__)

__all__ = [
    "AttackStep",
    "AttackChain",
    "AttackChainGenerator",
]


# ── Data types ──────────────────────────────────────────────────────────


@dataclass
class AttackStep:
    """A single step in a multi-step attack chain."""

    tool: str
    parameters: dict[str, Any] = field(default_factory=dict)
    expected_outcome: str = ""
    success_probability: float = 0.5
    execution_time_estimate: int = 180  # seconds
    dependencies: list[str] = field(default_factory=list)


@dataclass
class AttackChain:
    """A multi-step attack path from initial access to objective."""

    target: str
    steps: list[AttackStep] = field(default_factory=list)
    success_probability: float = 0.0
    estimated_time: int = 0
    required_tools: set[str] = field(default_factory=set)
    risk_level: str = "unknown"

    @property
    def hops(self) -> int:
        """Return the number of steps in this chain."""
        return len(self.steps)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "target": self.target,
            "steps": [
                {
                    "tool": s.tool,
                    "parameters": s.parameters,
                    "expected_outcome": s.expected_outcome,
                    "success_probability": s.success_probability,
                    "execution_time_estimate": s.execution_time_estimate,
                    "dependencies": s.dependencies,
                }
                for s in self.steps
            ],
            "success_probability": round(self.success_probability, 2),
            "estimated_time": self.estimated_time,
            "required_tools": sorted(self.required_tools),
            "risk_level": self.risk_level,
            "hops": self.hops,
        }


# ── Generator ──────────────────────────────────────────────────────────


class AttackChainGenerator:
    """Generates multi-step attack chains from target analysis.

    Uses the :class:`DecisionEngine` to profile the target, then selects
    an appropriate attack pattern and creates ordered steps with
    optimised parameters and success probabilities.
    """

    def __init__(self, decision_engine: DecisionEngine | None = None) -> None:
        self._engine = decision_engine or DecisionEngine()
        self._attack_patterns = self._init_attack_patterns()
        self._time_estimates = self._init_time_estimates()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_chain(
        self,
        target: str,
        objective: str = "comprehensive",
    ) -> AttackChain:
        """Generate an attack chain for *target*.

        Args:
            target: The target URL, IP, or domain.
            objective: ``"quick"``, ``"comprehensive"``, or a pattern-specific
                objective (e.g. ``"aws"``, ``"kubernetes"``, ``"ctf"``).

        Returns:
            An :class:`AttackChain` with ordered steps and compound metrics.
        """
        profile = self._engine.analyze_target(target)
        chain = AttackChain(target=target, risk_level=profile.risk_level)

        # Select attack pattern based on target type and objective.
        pattern = self._select_pattern(profile.target_type, objective)
        if not pattern:
            logger.debug(
                "No attack pattern for %s / %s; returning empty chain",
                profile.target_type.value,
                objective,
            )
            return chain

        # Create steps from the pattern.
        for step_config in pattern:
            tool = step_config["tool"]
            params = self._engine.optimize_parameters(tool, profile)

            # Success probability = tool effectiveness × profile confidence.
            effectiveness = self._engine.tool_effectiveness.get(
                profile.target_type.value, {}
            ).get(tool, 0.5)
            success_prob = effectiveness * profile.confidence_score

            exec_time = self._time_estimates.get(tool, 180)

            step = AttackStep(
                tool=tool,
                parameters=params,
                expected_outcome=f"Discover vulnerabilities using {tool}",
                success_probability=round(success_prob, 2),
                execution_time_estimate=exec_time,
            )
            chain.steps.append(step)
            chain.required_tools.add(tool)
            chain.estimated_time += exec_time

        # Calculate compound success probability.
        chain.success_probability = self.calculate_success_probability(chain)

        return chain

    @staticmethod
    def calculate_success_probability(chain: AttackChain) -> float:
        """Compound probability across sequential steps.

        For sequential steps, the overall probability is the product
        of each step's probability (all must succeed).
        """
        if not chain.steps:
            return 0.0
        prob = 1.0
        for step in chain.steps:
            prob *= step.success_probability
        return round(prob, 2)

    @staticmethod
    def estimate_effort(chain: AttackChain) -> str:
        """Classify effort as ``"low"``, ``"medium"``, or ``"high"``."""
        total = chain.estimated_time
        if total <= 300:
            return "low"
        if total <= 900:
            return "medium"
        return "high"

    # ------------------------------------------------------------------
    # Pattern selection
    # ------------------------------------------------------------------

    def _select_pattern(
        self,
        target_type: TargetType,
        objective: str,
    ) -> list[dict[str, Any]] | None:
        """Select the best attack pattern for *target_type* and *objective*."""
        patterns = self._attack_patterns

        if target_type == TargetType.WEB_APPLICATION:
            if objective == "quick":
                return (patterns.get("vulnerability_assessment") or [])[:2]
            return (patterns.get("web_reconnaissance") or []) + (
                patterns.get("vulnerability_assessment") or []
            )

        if target_type == TargetType.API_ENDPOINT:
            return patterns.get("api_testing")

        if target_type == TargetType.NETWORK_HOST:
            if objective == "comprehensive":
                return patterns.get("comprehensive_network_pentest")
            return patterns.get("network_discovery")

        if target_type == TargetType.BINARY_FILE:
            if objective == "ctf":
                return patterns.get("ctf_pwn_challenge")
            return patterns.get("binary_exploitation")

        if target_type == TargetType.CLOUD_SERVICE:
            return {
                "aws": "aws_security_assessment",
                "kubernetes": "kubernetes_security_assessment",
                "containers": "container_security_assessment",
                "iac": "iac_security_assessment",
            }.get(objective) and patterns.get(
                {
                    "aws": "aws_security_assessment",
                    "kubernetes": "kubernetes_security_assessment",
                    "containers": "container_security_assessment",
                    "iac": "iac_security_assessment",
                }[objective]
            )

        # Bug bounty objectives.
        if objective in (
            "bug_bounty_recon",
            "bug_bounty_hunting",
            "bug_bounty_high_impact",
        ):
            key = {
                "bug_bounty_recon": "bug_bounty_reconnaissance",
                "bug_bounty_hunting": "bug_bounty_vulnerability_hunting",
                "bug_bounty_high_impact": "bug_bounty_high_impact",
            }[objective]
            return patterns.get(key)

        return patterns.get("web_reconnaissance")

    # ------------------------------------------------------------------
    # Attack patterns
    # ------------------------------------------------------------------

    @staticmethod
    def _init_attack_patterns() -> dict[str, list[dict[str, Any]]]:
        """Multi-step attack patterns for different target types."""
        return {
            "web_reconnaissance": [
                {"tool": "nmap", "priority": 1, "params": {"scan_type": "-sV -sC", "ports": "80,443,8080,8443"}},
                {"tool": "httpx", "priority": 2, "params": {"probe": True, "tech_detect": True}},
                {"tool": "katana", "priority": 3, "params": {"depth": 3, "js_crawl": True}},
                {"tool": "gau", "priority": 4, "params": {"include_subs": True}},
                {"tool": "waybackurls", "priority": 5, "params": {"get_versions": False}},
                {"tool": "nuclei", "priority": 6, "params": {"severity": "critical,high", "tags": "tech"}},
                {"tool": "dirsearch", "priority": 7, "params": {"extensions": "php,html,js,txt", "threads": 30}},
                {"tool": "gobuster", "priority": 8, "params": {"mode": "dir", "extensions": "php,html,js,txt"}},
            ],
            "api_testing": [
                {"tool": "httpx", "priority": 1, "params": {"probe": True, "tech_detect": True}},
                {"tool": "arjun", "priority": 2, "params": {"method": "GET,POST", "stable": True}},
                {"tool": "x8", "priority": 3, "params": {"method": "GET", "wordlist": "/usr/share/wordlists/x8/params.txt"}},
                {"tool": "paramspider", "priority": 4, "params": {"level": 2}},
                {"tool": "nuclei", "priority": 5, "params": {"tags": "api,graphql,jwt", "severity": "high,critical"}},
                {"tool": "ffuf", "priority": 6, "params": {"mode": "parameter", "method": "POST"}},
            ],
            "network_discovery": [
                {"tool": "arp-scan", "priority": 1, "params": {"local_network": True}},
                {"tool": "nmap", "priority": 2, "params": {"scan_type": "-sn"}},
                {"tool": "masscan", "priority": 3, "params": {"rate": 1000}},
                {"tool": "rustscan", "priority": 4, "params": {"ulimit": 5000}},
                {"tool": "nmap-advanced", "priority": 5, "params": {"os_detection": True}},
            ],
            "vulnerability_assessment": [
                {"tool": "nuclei", "priority": 1, "params": {"severity": "critical,high,medium", "update": True}},
                {"tool": "jaeles", "priority": 2, "params": {"threads": 20, "timeout": 20}},
                {"tool": "dalfox", "priority": 3, "params": {"mining_dom": True, "mining_dict": True}},
                {"tool": "nikto", "priority": 4, "params": {"comprehensive": True}},
                {"tool": "sqlmap", "priority": 5, "params": {"crawl": 2, "batch": True}},
            ],
            "comprehensive_network_pentest": [
                {"tool": "autorecon", "priority": 1, "params": {"port_scans": "top-1000-ports", "service_scans": "default"}},
                {"tool": "rustscan", "priority": 2, "params": {"ulimit": 5000, "scripts": True}},
                {"tool": "nmap-advanced", "priority": 3, "params": {"aggressive": True, "nse_scripts": "vuln,exploit"}},
                {"tool": "enum4linux-ng", "priority": 4, "params": {"shares": True, "users": True, "groups": True, "policy": True}},
                {"tool": "responder", "priority": 5, "params": {"wpad": True, "duration": 180}},
            ],
            "binary_exploitation": [
                {"tool": "checksec", "priority": 1, "params": {}},
                {"tool": "ghidra", "priority": 2, "params": {"analysis_timeout": 300, "output_format": "xml"}},
                {"tool": "ropper", "priority": 3, "params": {"gadget_type": "rop", "quality": 2}},
                {"tool": "one-gadget", "priority": 4, "params": {"level": 1}},
                {"tool": "pwntools", "priority": 5, "params": {"exploit_type": "local"}},
            ],
            "ctf_pwn_challenge": [
                {"tool": "pwninit", "priority": 1, "params": {"template_type": "python"}},
                {"tool": "checksec", "priority": 2, "params": {}},
                {"tool": "ghidra", "priority": 3, "params": {"analysis_timeout": 180}},
                {"tool": "ropper", "priority": 4, "params": {"gadget_type": "all", "quality": 3}},
                {"tool": "angr", "priority": 5, "params": {"analysis_type": "symbolic"}},
                {"tool": "one-gadget", "priority": 6, "params": {"level": 2}},
            ],
            "aws_security_assessment": [
                {"tool": "prowler", "priority": 1, "params": {"provider": "aws", "output_format": "json"}},
                {"tool": "scout-suite", "priority": 2, "params": {"provider": "aws"}},
                {"tool": "cloudmapper", "priority": 3, "params": {"action": "collect"}},
                {"tool": "pacu", "priority": 4, "params": {"modules": "iam__enum_users_roles_policies_groups"}},
            ],
            "kubernetes_security_assessment": [
                {"tool": "kube-bench", "priority": 1, "params": {"output_format": "json"}},
                {"tool": "kube-hunter", "priority": 2, "params": {"report": "json"}},
                {"tool": "falco", "priority": 3, "params": {"duration": 120, "output_format": "json"}},
            ],
            "container_security_assessment": [
                {"tool": "trivy", "priority": 1, "params": {"scan_type": "image", "severity": "HIGH,CRITICAL"}},
                {"tool": "clair", "priority": 2, "params": {"output_format": "json"}},
                {"tool": "docker-bench-security", "priority": 3, "params": {}},
            ],
            "iac_security_assessment": [
                {"tool": "checkov", "priority": 1, "params": {"output_format": "json"}},
                {"tool": "terrascan", "priority": 2, "params": {"scan_type": "all", "output_format": "json"}},
                {"tool": "trivy", "priority": 3, "params": {"scan_type": "config", "severity": "HIGH,CRITICAL"}},
            ],
            "multi_cloud_assessment": [
                {"tool": "scout-suite", "priority": 1, "params": {"provider": "aws"}},
                {"tool": "prowler", "priority": 2, "params": {"provider": "aws"}},
                {"tool": "checkov", "priority": 3, "params": {"framework": "terraform"}},
                {"tool": "terrascan", "priority": 4, "params": {"scan_type": "all"}},
            ],
            "bug_bounty_reconnaissance": [
                {"tool": "amass", "priority": 1, "params": {"mode": "enum", "passive": False}},
                {"tool": "subfinder", "priority": 2, "params": {"silent": True, "all_sources": True}},
                {"tool": "httpx", "priority": 3, "params": {"probe": True, "tech_detect": True, "status_code": True}},
                {"tool": "katana", "priority": 4, "params": {"depth": 3, "js_crawl": True, "form_extraction": True}},
                {"tool": "gau", "priority": 5, "params": {"include_subs": True}},
                {"tool": "waybackurls", "priority": 6, "params": {"get_versions": False}},
                {"tool": "paramspider", "priority": 7, "params": {"level": 2}},
                {"tool": "arjun", "priority": 8, "params": {"method": "GET,POST", "stable": True}},
            ],
            "bug_bounty_vulnerability_hunting": [
                {"tool": "nuclei", "priority": 1, "params": {"severity": "critical,high", "tags": "rce,sqli,xss,ssrf"}},
                {"tool": "dalfox", "priority": 2, "params": {"mining_dom": True, "mining_dict": True}},
                {"tool": "sqlmap", "priority": 3, "params": {"batch": True, "level": 2, "risk": 2}},
                {"tool": "jaeles", "priority": 4, "params": {"threads": 20, "timeout": 20}},
                {"tool": "ffuf", "priority": 5, "params": {"match_codes": "200,204,301,302,307,401,403", "threads": 40}},
            ],
            "bug_bounty_high_impact": [
                {"tool": "nuclei", "priority": 1, "params": {"severity": "critical", "tags": "rce,sqli,ssrf,lfi,xxe"}},
                {"tool": "sqlmap", "priority": 2, "params": {"batch": True, "level": 3, "risk": 3, "tamper": "space2comment"}},
                {"tool": "jaeles", "priority": 3, "params": {"signatures": "rce,sqli,ssrf", "threads": 30}},
                {"tool": "dalfox", "priority": 4, "params": {"blind": True, "mining_dom": True, "custom_payload": "alert(document.domain)"}},
            ],
        }

    @staticmethod
    def _init_time_estimates() -> dict[str, int]:
        """Per-tool execution time estimates in seconds."""
        return {
            "nmap": 120,
            "gobuster": 300,
            "nuclei": 180,
            "nikto": 240,
            "sqlmap": 600,
            "ffuf": 200,
            "hydra": 900,
            "amass": 300,
            "ghidra": 300,
            "radare2": 180,
            "gdb": 120,
            "angr": 600,
            "pwntools": 240,
            "ropper": 120,
            "one-gadget": 60,
            "checksec": 30,
            "pwninit": 60,
            "prowler": 600,
            "scout-suite": 480,
            "cloudmapper": 300,
            "pacu": 420,
            "trivy": 180,
            "clair": 240,
            "kube-hunter": 300,
            "kube-bench": 120,
            "docker-bench-security": 180,
            "falco": 120,
            "checkov": 240,
            "terrascan": 200,
            "arp-scan": 60,
            "rustscan": 90,
            "masscan": 120,
            "nmap-advanced": 180,
            "autorecon": 600,
            "enum4linux-ng": 120,
            "smbmap": 60,
            "responder": 180,
            "subfinder": 60,
            "httpx": 60,
            "katana": 180,
            "gau": 120,
            "waybackurls": 60,
            "paramspider": 120,
            "arjun": 180,
            "x8": 120,
            "jaeles": 180,
            "dalfox": 180,
            "dirsearch": 180,
            "feroxbuster": 180,
            "netexec": 120,
            "wpscan": 300,
        }
