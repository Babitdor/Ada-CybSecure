"""Target-aware tool selection and parameter optimization engine.

Extracted and adapted from HexStrike AI v6.0's IntelligentDecisionEngine.

Provides context-aware tool recommendations based on target type, detected
technologies, and engagement objective (quick / comprehensive / stealth).

Usage::

    engine = DecisionEngine()
    profile = engine.analyze_target("https://example.com")
    tools = engine.select_optimal_tools(profile, objective="comprehensive")
    params = engine.optimize_parameters("nmap", profile, {"stealth": True})
"""

from __future__ import annotations

import logging
import os
import re
import socket
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)

__all__ = [
    "TargetType",
    "TechnologyStack",
    "TargetProfile",
    "DecisionEngine",
]


# ── Enums ──────────────────────────────────────────────────────────────


class TargetType(Enum):
    """Classification of a penetration-testing target."""

    WEB_APPLICATION = "web_application"
    NETWORK_HOST = "network_host"
    API_ENDPOINT = "api_endpoint"
    CLOUD_SERVICE = "cloud_service"
    MOBILE_APP = "mobile_app"
    BINARY_FILE = "binary_file"
    UNKNOWN = "unknown"


class TechnologyStack(Enum):
    """Common technology stacks for targeted parameter tuning."""

    APACHE = "apache"
    NGINX = "nginx"
    IIS = "iis"
    NODEJS = "nodejs"
    PHP = "php"
    PYTHON = "python"
    JAVA = "java"
    DOTNET = "dotnet"
    WORDPRESS = "wordpress"
    DRUPAL = "drupal"
    JOOMLA = "joomla"
    REACT = "react"
    ANGULAR = "angular"
    VUE = "vue"
    UNKNOWN = "unknown"


# ── Profile ────────────────────────────────────────────────────────────


@dataclass
class TargetProfile:
    """Analysis profile produced by :meth:`DecisionEngine.analyze_target`."""

    target: str
    target_type: TargetType = TargetType.UNKNOWN
    ip_addresses: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    services: dict[int, str] = field(default_factory=dict)
    technologies: list[TechnologyStack] = field(default_factory=list)
    cms_type: str | None = None
    cloud_provider: str | None = None
    security_headers: dict[str, str] = field(default_factory=dict)
    ssl_info: dict[str, Any] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    attack_surface_score: float = 0.0
    risk_level: str = "unknown"
    confidence_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "target": self.target,
            "target_type": self.target_type.value,
            "ip_addresses": self.ip_addresses,
            "open_ports": self.open_ports,
            "services": self.services,
            "technologies": [t.value for t in self.technologies],
            "cms_type": self.cms_type,
            "cloud_provider": self.cloud_provider,
            "attack_surface_score": self.attack_surface_score,
            "risk_level": self.risk_level,
            "confidence_score": self.confidence_score,
        }


# ── Decision Engine ────────────────────────────────────────────────────


class DecisionEngine:
    """Target-aware tool selection and parameter optimisation.

    Analyses a target string to determine its type, detect technologies,
    and recommend the most effective tools and parameters for the job.
    """

    def __init__(self) -> None:
        self.tool_effectiveness = self._initialize_tool_effectiveness()
        self.technology_signatures = self._initialize_technology_signatures()
        self.attack_patterns = self._initialize_attack_patterns()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze_target(self, target: str) -> TargetProfile:
        """Analyse *target* and return a comprehensive :class:`TargetProfile`."""
        profile = TargetProfile(target=target)
        profile.target_type = self._determine_target_type(target)

        if profile.target_type in (TargetType.WEB_APPLICATION, TargetType.API_ENDPOINT):
            profile.ip_addresses = self._resolve_domain(target)

        if profile.target_type == TargetType.WEB_APPLICATION:
            profile.technologies = self._detect_technologies(target)
            profile.cms_type = self._detect_cms(target)

        profile.attack_surface_score = self._calculate_attack_surface(profile)
        profile.risk_level = self._determine_risk_level(profile)
        profile.confidence_score = self._calculate_confidence(profile)
        return profile

    def select_optimal_tools(
        self,
        profile: TargetProfile,
        objective: str = "comprehensive",
    ) -> list[str]:
        """Select the best tools for *profile* given an *objective*.

        Objectives:
            ``"quick"``         — top 3 most effective tools.
            ``"comprehensive"`` — all tools with effectiveness > 0.7.
            ``"stealth"``       — passive / low-noise tools only.
        """
        effectiveness_map = self.tool_effectiveness.get(profile.target_type.value, {})
        base_tools = list(effectiveness_map.keys())

        if objective == "quick":
            sorted_tools = sorted(
                base_tools, key=lambda t: effectiveness_map.get(t, 0), reverse=True
            )
            selected = sorted_tools[:3]
        elif objective == "comprehensive":
            selected = [t for t in base_tools if effectiveness_map.get(t, 0) > 0.7]
        elif objective == "stealth":
            stealth = {"amass", "subfinder", "httpx", "nuclei"}
            selected = [t for t in base_tools if t in stealth]
        else:
            selected = base_tools

        # Inject technology-specific tools.
        for tech in profile.technologies:
            if tech == TechnologyStack.WORDPRESS and "wpscan" not in selected:
                selected.append("wpscan")
            elif tech == TechnologyStack.PHP and "nikto" not in selected:
                selected.append("nikto")

        return selected

    def optimize_parameters(
        self,
        tool: str,
        profile: TargetProfile,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return optimised parameters for *tool* given *profile* and *context*.

        *context* may carry keys such as ``stealth``, ``aggressive``, ``quick``,
        ``objective``, ``username``, ``password``, etc.
        """
        if context is None:
            context = {}

        optimizer = getattr(self, f"_optimize_{tool.replace('-', '_')}_params", None)
        if optimizer is not None:
            return optimizer(profile, context)

        logger.debug("No specific parameter optimizer for %r; returning empty", tool)
        return {}

    # ------------------------------------------------------------------
    # Target classification
    # ------------------------------------------------------------------

    @staticmethod
    def _determine_target_type(target: str) -> TargetType:
        """Classify a target string into a :class:`TargetType`."""
        if target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlparse(target)
            if "/api/" in parsed.path or parsed.path.endswith("/api"):
                return TargetType.API_ENDPOINT
            return TargetType.WEB_APPLICATION

        if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target):
            return TargetType.NETWORK_HOST

        if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
            return TargetType.WEB_APPLICATION

        if target.endswith((".exe", ".bin", ".elf", ".so", ".dll")):
            return TargetType.BINARY_FILE

        if any(
            cloud in target.lower()
            for cloud in ["amazonaws.com", "azure", "googleapis.com"]
        ):
            return TargetType.CLOUD_SERVICE

        return TargetType.UNKNOWN

    @staticmethod
    def _resolve_domain(target: str) -> list[str]:
        """Resolve a domain to its IP addresses."""
        try:
            hostname = (
                urllib.parse.urlparse(target).hostname
                if target.startswith(("http://", "https://"))
                else target
            )
            if hostname:
                return [socket.gethostbyname(hostname)]
        except OSError:
            pass
        return []

    @staticmethod
    def _detect_technologies(target: str) -> list[TechnologyStack]:
        """Detect likely technologies from the target string (heuristic)."""
        technologies: list[TechnologyStack] = []
        lower = target.lower()

        if "wordpress" in lower or "wp-" in lower:
            technologies.append(TechnologyStack.WORDPRESS)
        if any(ext in lower for ext in (".php", "php")):
            technologies.append(TechnologyStack.PHP)
        if any(ext in lower for ext in (".asp", ".aspx")):
            technologies.append(TechnologyStack.DOTNET)

        return technologies if technologies else [TechnologyStack.UNKNOWN]

    @staticmethod
    def _detect_cms(target: str) -> str | None:
        """Detect a known CMS from the target string."""
        lower = target.lower()
        if "wordpress" in lower or "wp-" in lower:
            return "WordPress"
        if "drupal" in lower:
            return "Drupal"
        if "joomla" in lower:
            return "Joomla"
        return None

    # ------------------------------------------------------------------
    # Scoring helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _calculate_attack_surface(profile: TargetProfile) -> float:
        """Heuristic attack-surface score (0–10)."""
        score = 0.0
        if profile.ip_addresses:
            score += 2.0
        if profile.technologies and TechnologyStack.UNKNOWN not in profile.technologies:
            score += 2.0
        if profile.cms_type:
            score += 1.0
        if profile.target_type == TargetType.WEB_APPLICATION:
            score += 2.0
        elif profile.target_type == TargetType.NETWORK_HOST:
            score += 3.0
        return min(score, 10.0)

    @staticmethod
    def _determine_risk_level(profile: TargetProfile) -> str:
        """Return ``"low"``, ``"medium"``, or ``"high"``."""
        score = profile.attack_surface_score
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    @staticmethod
    def _calculate_confidence(profile: TargetProfile) -> float:
        """Confidence in the analysis (0–1)."""
        confidence = 0.5
        if profile.target_type != TargetType.UNKNOWN:
            confidence += 0.2
        if profile.ip_addresses:
            confidence += 0.1
        if profile.technologies and TechnologyStack.UNKNOWN not in profile.technologies:
            confidence += 0.1
        if profile.cms_type:
            confidence += 0.1
        return min(confidence, 1.0)

    # ------------------------------------------------------------------
    # Effectiveness ratings
    # ------------------------------------------------------------------

    @staticmethod
    def _initialize_tool_effectiveness() -> dict[str, dict[str, float]]:
        """Tool effectiveness ratings per target type (0–1)."""
        return {
            TargetType.WEB_APPLICATION.value: {
                "nmap": 0.8,
                "gobuster": 0.9,
                "nuclei": 0.95,
                "nikto": 0.85,
                "sqlmap": 0.9,
                "ffuf": 0.9,
                "feroxbuster": 0.85,
                "katana": 0.88,
                "httpx": 0.85,
                "wpscan": 0.95,
                "dirsearch": 0.87,
                "gau": 0.82,
                "waybackurls": 0.8,
                "arjun": 0.9,
                "paramspider": 0.85,
                "x8": 0.88,
                "jaeles": 0.92,
                "dalfox": 0.93,
                "anew": 0.7,
                "qsreplace": 0.75,
                "uro": 0.7,
            },
            TargetType.NETWORK_HOST.value: {
                "nmap": 0.95,
                "nmap-advanced": 0.97,
                "masscan": 0.92,
                "rustscan": 0.9,
                "autorecon": 0.95,
                "enum4linux": 0.8,
                "enum4linux-ng": 0.88,
                "smbmap": 0.85,
                "rpcclient": 0.82,
                "nbtscan": 0.75,
                "arp-scan": 0.85,
                "responder": 0.88,
                "hydra": 0.8,
                "netexec": 0.85,
                "amass": 0.7,
            },
            TargetType.API_ENDPOINT.value: {
                "nuclei": 0.9,
                "ffuf": 0.85,
                "arjun": 0.95,
                "paramspider": 0.88,
                "httpx": 0.9,
                "x8": 0.92,
                "katana": 0.85,
                "jaeles": 0.88,
            },
            TargetType.CLOUD_SERVICE.value: {
                "prowler": 0.95,
                "scout-suite": 0.92,
                "cloudmapper": 0.88,
                "pacu": 0.85,
                "trivy": 0.9,
                "clair": 0.85,
                "kube-hunter": 0.9,
                "kube-bench": 0.88,
                "docker-bench-security": 0.85,
                "falco": 0.87,
                "checkov": 0.9,
                "terrascan": 0.88,
            },
            TargetType.BINARY_FILE.value: {
                "ghidra": 0.95,
                "radare2": 0.9,
                "gdb": 0.85,
                "angr": 0.88,
                "pwntools": 0.9,
                "ropgadget": 0.85,
                "ropper": 0.88,
                "one-gadget": 0.82,
                "checksec": 0.75,
                "strings": 0.7,
                "objdump": 0.75,
                "binwalk": 0.8,
                "pwninit": 0.85,
            },
        }

    # ------------------------------------------------------------------
    # Technology signatures
    # ------------------------------------------------------------------

    @staticmethod
    def _initialize_technology_signatures() -> dict[str, dict[str, list[str]]]:
        """Header / content / port signatures for tech detection."""
        return {
            "headers": {
                TechnologyStack.APACHE.value: ["Apache", "apache"],
                TechnologyStack.NGINX.value: ["nginx", "Nginx"],
                TechnologyStack.IIS.value: ["Microsoft-IIS", "IIS"],
                TechnologyStack.PHP.value: ["PHP", "X-Powered-By: PHP"],
                TechnologyStack.NODEJS.value: ["Express", "X-Powered-By: Express"],
                TechnologyStack.PYTHON.value: ["Django", "Flask", "Werkzeug"],
                TechnologyStack.JAVA.value: ["Tomcat", "JBoss", "WebLogic"],
                TechnologyStack.DOTNET.value: ["ASP.NET", "X-AspNet-Version"],
            },
            "content": {
                TechnologyStack.WORDPRESS.value: [
                    "wp-content",
                    "wp-includes",
                    "WordPress",
                ],
                TechnologyStack.DRUPAL.value: ["Drupal", "drupal", "/sites/default"],
                TechnologyStack.JOOMLA.value: [
                    "Joomla",
                    "joomla",
                    "/administrator",
                ],
                TechnologyStack.REACT.value: [
                    "React",
                    "react",
                    "__REACT_DEVTOOLS",
                ],
                TechnologyStack.ANGULAR.value: [
                    "Angular",
                    "angular",
                    "ng-version",
                ],
                TechnologyStack.VUE.value: ["Vue", "vue", "__VUE__"],
            },
            "ports": {
                TechnologyStack.APACHE.value: [80, 443, 8080, 8443],
                TechnologyStack.NGINX.value: [80, 443, 8080],
                TechnologyStack.IIS.value: [80, 443, 8080],
                TechnologyStack.NODEJS.value: [3000, 8000, 8080, 9000],
            },
        }

    # ------------------------------------------------------------------
    # Attack patterns
    # ------------------------------------------------------------------

    @staticmethod
    def _initialize_attack_patterns() -> dict[str, list[dict[str, Any]]]:
        """Common multi-step attack patterns."""
        return {
            "web_reconnaissance": [
                {
                    "tool": "nmap",
                    "priority": 1,
                    "params": {
                        "scan_type": "-sV -sC",
                        "ports": "80,443,8080,8443",
                    },
                },
                {"tool": "httpx", "priority": 2, "params": {"probe": True, "tech_detect": True}},
                {"tool": "katana", "priority": 3, "params": {"depth": 3, "js_crawl": True}},
                {"tool": "gau", "priority": 4, "params": {"include_subs": True}},
                {"tool": "waybackurls", "priority": 5, "params": {"get_versions": False}},
                {
                    "tool": "nuclei",
                    "priority": 6,
                    "params": {"severity": "critical,high", "tags": "tech"},
                },
                {
                    "tool": "dirsearch",
                    "priority": 7,
                    "params": {"extensions": "php,html,js,txt", "threads": 30},
                },
                {
                    "tool": "gobuster",
                    "priority": 8,
                    "params": {"mode": "dir", "extensions": "php,html,js,txt"},
                },
            ],
            "api_testing": [
                {"tool": "httpx", "priority": 1, "params": {"probe": True, "tech_detect": True}},
                {"tool": "arjun", "priority": 2, "params": {"method": "GET,POST", "stable": True}},
                {
                    "tool": "x8",
                    "priority": 3,
                    "params": {
                        "method": "GET",
                        "wordlist": "/usr/share/wordlists/x8/params.txt",
                    },
                },
                {"tool": "paramspider", "priority": 4, "params": {"level": 2}},
                {
                    "tool": "nuclei",
                    "priority": 5,
                    "params": {"tags": "api,graphql,jwt", "severity": "high,critical"},
                },
                {"tool": "ffuf", "priority": 6, "params": {"mode": "parameter", "method": "POST"}},
            ],
            "network_discovery": [
                {"tool": "arp-scan", "priority": 1, "params": {"local_network": True}},
                {"tool": "nmap", "priority": 2, "params": {"scan_type": "-sn"}},
                {"tool": "masscan", "priority": 3, "params": {"rate": 1000}},
                {"tool": "rustscan", "priority": 4, "params": {"ulimit": 5000}},
                {"tool": "nmap-advanced", "priority": 5, "params": {"os_detection": True}},
            ],
        }

    # ------------------------------------------------------------------
    # Per-tool parameter optimizers
    # ------------------------------------------------------------------

    @staticmethod
    def _optimize_nmap_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        if profile.target_type == TargetType.WEB_APPLICATION:
            params["scan_type"] = "-sV -sC"
            params["ports"] = "80,443,8080,8443,8000,9000"
        elif profile.target_type == TargetType.NETWORK_HOST:
            params["scan_type"] = "-sS -O"
            params["additional_args"] = "--top-ports 1000"
        timing = "-T2" if context.get("stealth") else "-T4"
        params["additional_args"] = params.get("additional_args", "") + f" {timing}"
        return params

    @staticmethod
    def _optimize_gobuster_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"url": profile.target, "mode": "dir"}
        ext_map = {
            TechnologyStack.PHP: "php,html,txt,xml",
            TechnologyStack.DOTNET: "asp,aspx,html,txt",
            TechnologyStack.JAVA: "jsp,html,txt,xml",
        }
        ext = "html,php,txt,js"
        for tech, val in ext_map.items():
            if tech in profile.technologies:
                ext = val
                break
        threads = " -t 50" if context.get("aggressive") else " -t 20"
        params["additional_args"] = f"-x {ext}{threads}"
        return params

    @staticmethod
    def _optimize_nuclei_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        params["severity"] = "critical,high" if context.get("quick") else "critical,high,medium"
        tags = []
        tech_tag_map = {
            TechnologyStack.WORDPRESS: "wordpress",
            TechnologyStack.DRUPAL: "drupal",
            TechnologyStack.JOOMLA: "joomla",
        }
        for tech, tag in tech_tag_map.items():
            if tech in profile.technologies:
                tags.append(tag)
        if tags:
            params["tags"] = ",".join(tags)
        return params

    @staticmethod
    def _optimize_sqlmap_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"url": profile.target}
        if TechnologyStack.PHP in profile.technologies:
            params["additional_args"] = "--dbms=mysql --batch"
        elif TechnologyStack.DOTNET in profile.technologies:
            params["additional_args"] = "--dbms=mssql --batch"
        else:
            params["additional_args"] = "--batch"
        if context.get("aggressive"):
            params["additional_args"] += " --level=3 --risk=2"
        return params

    @staticmethod
    def _optimize_ffuf_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"url": profile.target}
        if profile.target_type == TargetType.API_ENDPOINT:
            params["match_codes"] = "200,201,202,204,301,302,401,403"
        else:
            params["match_codes"] = "200,204,301,302,307,401,403"
        params["additional_args"] = "-t 10 -p 1" if context.get("stealth") else "-t 40"
        return params

    @staticmethod
    def _optimize_hydra_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        port_service = {22: "ssh", 21: "ftp", 80: "http-get", 443: "https-get"}
        service = "ssh"
        for port, svc in port_service.items():
            if port in profile.open_ports:
                service = svc
                break
        params["service"] = service
        params["additional_args"] = "-t 4 -w 30"
        return params

    @staticmethod
    def _optimize_rustscan_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        if context.get("stealth"):
            params.update(ulimit=1000, batch_size=500, timeout=3000)
        elif context.get("aggressive"):
            params.update(ulimit=10000, batch_size=8000, timeout=800)
        else:
            params.update(ulimit=5000, batch_size=4500, timeout=1500)
        if context.get("objective") == "comprehensive":
            params["scripts"] = True
        return params

    @staticmethod
    def _optimize_masscan_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        if context.get("stealth"):
            params["rate"] = 100
        elif context.get("aggressive"):
            params["rate"] = 10000
        else:
            params["rate"] = 1000
        if context.get("service_detection", True):
            params["banners"] = True
        return params

    @staticmethod
    def _optimize_nmap_advanced_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        if context.get("stealth"):
            params.update(scan_type="-sS", timing="T2", stealth=True)
        elif context.get("aggressive"):
            params.update(scan_type="-sS", timing="T4", aggressive=True)
        else:
            params.update(scan_type="-sS", timing="T4", os_detection=True, version_detection=True)
        if profile.target_type == TargetType.WEB_APPLICATION:
            params["nse_scripts"] = "http-*,ssl-*"
        elif profile.target_type == TargetType.NETWORK_HOST:
            params["nse_scripts"] = "default,discovery,safe"
        return params

    @staticmethod
    def _optimize_enum4linux_ng_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        params.update(shares=True, users=True, groups=True, policy=True)
        for key in ("username", "password", "domain"):
            if context.get(key):
                params[key] = context[key]
        return params

    @staticmethod
    def _optimize_autorecon_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target}
        if context.get("quick"):
            params.update(port_scans="top-100-ports", timeout=180)
        else:
            params.update(port_scans="top-1000-ports", timeout=600)
        params["output_dir"] = f"/tmp/autorecon_{profile.target.replace('.', '_')}"
        return params

    @staticmethod
    def _optimize_ghidra_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"binary": profile.target}
        if context.get("quick"):
            params["analysis_timeout"] = 120
        elif context.get("comprehensive", True):
            params["analysis_timeout"] = 600
        else:
            params["analysis_timeout"] = 300
        binary_name = os.path.basename(profile.target).replace(".", "_")
        params["project_name"] = f"hexstrike_{binary_name}"
        return params

    @staticmethod
    def _optimize_pwntools_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target_binary": profile.target}
        if context.get("remote_host") and context.get("remote_port"):
            params.update(
                exploit_type="remote",
                target_host=context["remote_host"],
                target_port=context["remote_port"],
            )
        else:
            params["exploit_type"] = "local"
        return params

    @staticmethod
    def _optimize_ropper_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"binary": profile.target}
        exploit_type = context.get("exploit_type", "")
        if exploit_type == "rop":
            params.update(gadget_type="rop", quality=3)
        elif exploit_type == "jop":
            params.update(gadget_type="jop", quality=2)
        else:
            params.update(gadget_type="all", quality=2)
        if context.get("arch"):
            params["arch"] = context["arch"]
        return params

    @staticmethod
    def _optimize_angr_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"binary": profile.target}
        if context.get("symbolic_execution", True):
            params["analysis_type"] = "symbolic"
        elif context.get("cfg_analysis"):
            params["analysis_type"] = "cfg"
        else:
            params["analysis_type"] = "static"
        if context.get("find_address"):
            params["find_address"] = context["find_address"]
        if context.get("avoid_addresses"):
            params["avoid_addresses"] = context["avoid_addresses"]
        return params

    @staticmethod
    def _optimize_prowler_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"provider": "aws"}
        if context.get("cloud_provider"):
            params["provider"] = context["cloud_provider"]
        if context.get("aws_profile"):
            params["profile"] = context["aws_profile"]
        if context.get("aws_region"):
            params["region"] = context["aws_region"]
        params.update(output_format="json", output_dir=f"/tmp/prowler_{params['provider']}")
        return params

    @staticmethod
    def _optimize_scout_suite_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"provider": "aws"}
        if context.get("cloud_provider"):
            params["provider"] = context["cloud_provider"]
        if params["provider"] == "aws" and context.get("aws_profile"):
            params["profile"] = context["aws_profile"]
        params["report_dir"] = f"/tmp/scout-suite_{params['provider']}"
        return params

    @staticmethod
    def _optimize_kube_hunter_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"report": "json"}
        for key in ("target", "cidr", "interface"):
            if context.get(key):
                params[key] = context[key]
        if context.get("active_hunting"):
            params["active"] = True
        return params

    @staticmethod
    def _optimize_trivy_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"target": profile.target, "output_format": "json"}
        if profile.target.startswith(("docker.io/", "gcr.io/", "quay.io/")) or ":" in profile.target:
            params["scan_type"] = "image"
        elif os.path.isdir(profile.target):
            params["scan_type"] = "fs"
        else:
            params["scan_type"] = "image"
        params["severity"] = context.get("severity", "HIGH,CRITICAL")
        return params

    @staticmethod
    def _optimize_checkov_params(
        profile: TargetProfile,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "directory": profile.target,
            "output_format": "json",
        }
        if context.get("framework"):
            params["framework"] = context["framework"]
        elif os.path.isdir(profile.target):
            files = set(os.listdir(profile.target))
            if any(f.endswith(".tf") for f in files):
                params["framework"] = "terraform"
            elif any(f.endswith((".yaml", ".yml")) for f in files):
                params["framework"] = "kubernetes"
        return params
