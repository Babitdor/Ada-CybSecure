"""Central registry of available security tools.

Mirrors apps/worker/src/tools/toolRegistry.ts

Provides tool discovery, availability checking, categorised access, and
target-aware tool selection via the integrated :class:`DecisionEngine`.

Agents query the registry to decide which tools they can invoke for a
given phase of the penetration test.
"""

from dataclasses import dataclass, field
import logging
import shutil
from typing import Any

from ada.src.tools.decision_engine import DecisionEngine, TargetProfile

logger = logging.getLogger(__name__)

__all__ = [
    "ToolCommand",
    "SecurityTool",
    "ToolRegistry",
]


@dataclass
class ToolCommand:
    """A specific command / mode for a security tool.

    Attributes:
        name: Short identifier for this command mode (e.g. ``"scan"``).
        description: Human-readable explanation of what the command does.
        command_template: Shell command with ``{target}`` (and optionally
            ``{output}``) placeholders.  Example:
            ``'nmap -sV -sC -p- -oX {output} {target}'``.
        output_format: Expected output format — one of
            ``'xml'``, ``'json'``, ``'jsonl'``, or ``'text'``.
    """

    name: str
    description: str
    command_template: str
    output_format: str  # 'xml' | 'json' | 'jsonl' | 'text'


@dataclass
class SecurityTool:
    """Definition of an external security tool that Shannon can invoke.

    Attributes:
        name: Canonical tool name (lowercase, e.g. ``'nmap'``).
        description: One-liner explaining the tool's purpose.
        category: Functional category — ``'recon'``, ``'vuln-scan'``,
            ``'exploit'``, ``'analysis'``, or ``'fuzzing'``.
        binary: Name of the executable looked up via ``shutil.which``.
        commands: Mapping of command-name → :class:`ToolCommand`.
        sandbox: Run air-gapped (``--network none``) — exploit validation /
            malware detonation that must never reach the network.
        requires_tor: Always route this tool through the verified Tor sidecar.
        needs_raw_socket: Needs CAP_NET_RAW/CAP_NET_ADMIN (SYN scans, packet
            crafting). The container backend runs these as root with only
            those two capabilities granted back, instead of the default
            non-root user — see ContainerExecutionBackend.RAW_SOCKET_CAPS.
    """

    name: str
    description: str
    category: str  # 'recon' | 'vuln-scan' | 'exploit' | 'analysis' | 'fuzzing'
    binary: str
    commands: dict[str, ToolCommand] = field(default_factory=dict)
    sandbox: bool = False
    requires_tor: bool = False
    needs_raw_socket: bool = False

    @property
    def is_available(self) -> bool:
        """Return ``True`` if the tool binary is on ``$PATH``."""
        return shutil.which(self.binary) is not None


class ToolRegistry:
    """Central registry of available security tools.

    Provides tool discovery, availability checking, and categorised access.
    Tools register themselves and agents can query what's available.

    Usage::

        registry = ToolRegistry()
        available = registry.get_available()
        nmap = registry.get("nmap")
    """

    def __init__(self, *, load_plugins: bool = True, decision_engine: DecisionEngine | None = None) -> None:
        self._tools: dict[str, SecurityTool] = {}
        self.plugins: list[str] = []
        self._decision_engine = decision_engine or DecisionEngine()
        self._register_defaults()
        if load_plugins:
            self._load_plugins()

    def _load_plugins(self) -> None:
        """Discover pip-installed plugins (``ada.tools`` entry points)."""
        try:
            from ada.src.core.plugin_loader import load_plugins

            self.plugins = load_plugins(self)
        except Exception as exc:  # never let plugin discovery break startup
            logger.warning("Plugin discovery failed: %s", exc)

    # ── Decision-engine integration ────────────────────────────────────

    def analyze_target(self, target: str) -> TargetProfile:
        """Analyse *target* and return a :class:`TargetProfile`.

        Delegates to the internal :class:`DecisionEngine`.
        """
        return self._decision_engine.analyze_target(target)

    def suggest_tools(
        self,
        target: str,
        objective: str = "comprehensive",
    ) -> list[str]:
        """Suggest optimal tools for *target* given an *objective*.

        Analyses the target, then returns a ranked list of tool names
        best suited to the target type and objective.

        Objectives:
            ``"quick"``         — top 3 most effective tools.
            ``"comprehensive"`` — all tools with effectiveness > 0.7.
            ``"stealth"``       — passive / low-noise tools only.
        """
        profile = self._decision_engine.analyze_target(target)
        return self._decision_engine.select_optimal_tools(profile, objective=objective)

    def get_optimized_params(
        self,
        tool: str,
        target: str,
        **context: Any,
    ) -> dict[str, Any]:
        """Return optimised parameters for *tool* against *target*.

        Extra keyword arguments (``stealth=True``, ``aggressive=True``, etc.)
        are forwarded to the decision engine's parameter optimizer.
        """
        profile = self._decision_engine.analyze_target(target)
        return self._decision_engine.optimize_parameters(tool, profile, context=context)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def register(self, tool: SecurityTool) -> None:
        """Register a :class:`SecurityTool` (or replace an existing one)."""
        if tool.name in self._tools:
            logger.warning("Overwriting existing tool registration: %s", tool.name)
        self._tools[tool.name] = tool
        logger.debug("Registered tool: %s (binary=%s)", tool.name, tool.binary)

    def get(self, name: str) -> SecurityTool | None:
        """Look up a tool by its canonical name.

        Returns ``None`` if the tool is not registered.
        """
        return self._tools.get(name)

    def get_available(self) -> list[SecurityTool]:
        """Return only tools whose binary is present on ``$PATH``."""
        return [t for t in self._tools.values() if t.is_available]

    def get_by_category(self, category: str) -> list[SecurityTool]:
        """Return all registered tools that belong to *category*."""
        return [t for t in self._tools.values() if t.category == category]

    def check_all(self) -> dict[str, bool]:
        """Return a mapping of ``{tool_name: is_available}``."""
        return {name: tool.is_available for name, tool in self._tools.items()}

    def summary(self) -> str:
        """Human-readable summary of every registered tool and its status."""
        lines: list[str] = ["Security Tool Registry", "=" * 50]
        for name, tool in sorted(self._tools.items()):
            status = "✓" if tool.is_available else "✗"
            lines.append(
                f"  [{status}] {name:<14} {tool.category:<12} "
                f"binary={tool.binary}"
            )
            for cmd_name, cmd in tool.commands.items():
                lines.append(
                    f"        └─ {cmd_name}: {cmd.description} "
                    f"(fmt={cmd.output_format})"
                )
        lines.append("=" * 50)
        available = sum(1 for t in self._tools.values() if t.is_available)
        lines.append(
            f"Total: {len(self._tools)} registered, "
            f"{available} available on PATH"
        )
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Default tool registrations
    # ------------------------------------------------------------------

    def _register_defaults(self) -> None:
        """Populate the registry with Shannon's default security toolset."""

        # ── Nmap ─────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="nmap",
            description="Network exploration and security auditing",
            category="recon",
            binary="nmap",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Full port scan with service/version detection",
                    command_template="nmap -sV -sC -p- -oX {output} {target}",
                    output_format="xml",
                ),
            },
            needs_raw_socket=True,
        ))

        # ── Nuclei ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="nuclei",
            description="Fast template-based vulnerability scanner",
            category="vuln-scan",
            binary="nuclei",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Template-based vulnerability scan",
                    command_template=(
                        "nuclei -u {target} -jsonl -o {output}"
                    ),
                    output_format="jsonl",
                ),
            },
        ))

        # ── Subfinder ────────────────────────────────────────────────
        self.register(SecurityTool(
            name="subfinder",
            description="Passive subdomain enumeration tool",
            category="recon",
            binary="subfinder",
            commands={
                "enumerate": ToolCommand(
                    name="enumerate",
                    description="Passive subdomain enumeration",
                    command_template=(
                        "subfinder -d {target} -json -o {output}"
                    ),
                    output_format="json",
                ),
            },
        ))

        # ── WhatWeb ──────────────────────────────────────────────────
        self.register(SecurityTool(
            name="whatweb",
            description="Web technology fingerprinting tool",
            category="recon",
            binary="whatweb",
            commands={
                "fingerprint": ToolCommand(
                    name="fingerprint",
                    description="Web technology detection and fingerprinting",
                    command_template=(
                        "whatweb --log-json={output} {target}"
                    ),
                    output_format="json",
                ),
            },
        ))

        # ── ffuf ─────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="ffuf",
            description="Fast web fuzzer for directories, parameters and vhosts",
            category="fuzzing",
            binary="ffuf",
            commands={
                "fuzz": ToolCommand(
                    name="fuzz",
                    description="Directory and parameter fuzzing",
                    command_template=(
                        "ffuf -u {target}/FUZZ -w {wordlist} "
                        "-o {output} -of json"
                    ),
                    output_format="json",
                ),
            },
        ))

        # ── Naabu ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="naabu",
            description="Fast port scanning tool",
            category="recon",
            binary="naabu",
            commands={
                "portscan": ToolCommand(
                    name="portscan",
                    description="Fast SYN/CONNECT port scanning",
                    command_template=(
                        "naabu -host {target} -json -o {output}"
                    ),
                    output_format="json",
                ),
            },
            needs_raw_socket=True,
        ))

        # ── Amass ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="amass",
            description="Attack surface mapping and asset discovery",
            category="recon",
            binary="amass",
            commands={
                "enum": ToolCommand(
                    name="enum",
                    description="Attack surface mapping via DNS enumeration",
                    command_template=(
                        "amass enum -d {target} -json {output}"
                    ),
                    output_format="json",
                ),
            },
        ))

        # ── sqlmap ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="sqlmap",
            description="Automatic SQL injection detection and exploitation",
            category="exploit",
            binary="sqlmap",
            commands={
                "test": ToolCommand(
                    name="test",
                    description="SQL injection testing against a URL",
                    command_template=(
                        "sqlmap -u {target} --batch --random-agent"
                    ),
                    output_format="text",
                ),
            },
        ))

        # ── Schemathesis ─────────────────────────────────────────────
        self.register(SecurityTool(
            name="schemathesis",
            description="API schema-based fuzzing and testing",
            category="fuzzing",
            binary="schemathesis",
            commands={
                "api-fuzz": ToolCommand(
                    name="api-fuzz",
                    description="Fuzz API endpoints based on OpenAPI/Swagger schema",
                    command_template=(
                        "schemathesis run {target}"
                    ),
                    output_format="text",
                ),
            },
        ))

        # ── YARA ─────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="yara",
            description="Pattern matching for malware analysis",
            category="analysis",
            binary="yara",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Scan files/directories with YARA rules",
                    command_template=(
                        "yara -r -s {rules} {target}"
                    ),
                    output_format="text",
                ),
            },
        ))

        # ══════════════════════════════════════════════════════════════
        # New tools added from web research (Iteration 1/5)
        # ══════════════════════════════════════════════════════════════

        # ── Masscan ──────────────────────────────────────────────────
        self.register(SecurityTool(
            name="masscan",
            description="Fast TCP port scanner (PRD_1 recommended)",
            category="recon",
            binary="masscan",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Fast TCP port scan across all ports",
                    command_template="masscan {target} -p1-65535 --rate=1000 -oJ {output}",
                    output_format="json",
                ),
            },
            needs_raw_socket=True,
        ))

        # ── dnsx ──────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="dnsx",
            description="Multi-purpose DNS query toolkit (projectdiscovery)",
            category="recon",
            binary="dnsx",
            commands={
                "resolve": ToolCommand(
                    name="resolve",
                    description="Resolve DNS records (A, AAAA, CNAME, etc.)",
                    command_template="dnsx -d {target} -json -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ── httpx ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="httpx",
            description="HTTP probing and live host discovery (projectdiscovery)",
            category="recon",
            binary="httpx",
            commands={
                "probe": ToolCommand(
                    name="probe",
                    description="Probe for live HTTP/HTTPS hosts",
                    command_template="httpx -l {target} -json -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ── Katana ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="katana",
            description="Web crawler and spider (projectdiscovery)",
            category="recon",
            binary="katana",
            commands={
                "crawl": ToolCommand(
                    name="crawl",
                    description="Crawl web application for endpoints",
                    command_template="katana -u {target} -json -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ── gau ──────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="gau",
            description="Get All URLs from web archives (Wayback, AlienVault, etc.)",
            category="recon",
            binary="gau",
            commands={
                "fetch": ToolCommand(
                    name="fetch",
                    description="Fetch known URLs from web archives",
                    command_template="gau {target} --o {output}",
                    output_format="text",
                ),
            },
        ))

        # ── tlsx ─────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="tlsx",
            description="TLS/SSL certificate enumeration (projectdiscovery)",
            category="recon",
            binary="tlsx",
            commands={
                "enumerate": ToolCommand(
                    name="enumerate",
                    description="Enumerate TLS certificates for a target",
                    command_template="tlsx -host {target} -json -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ── Nikto ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="nikto",
            description="Web server vulnerability scanner",
            category="vuln-scan",
            binary="nikto",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Scan web server for known vulnerabilities",
                    command_template="nikto -h {target} -o {output} -Format json",
                    output_format="json",
                ),
            },
        ))

        # ── Trivy ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="trivy",
            description="All-in-one vulnerability scanner (containers, IaC, cloud, deps)",
            category="vuln-scan",
            binary="trivy",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Scan a target for vulnerabilities",
                    command_template="trivy fs --format json --output {output} {target}",
                    output_format="json",
                ),
            },
        ))

        # ── Gobuster ──────────────────────────────────────────────────
        self.register(SecurityTool(
            name="gobuster",
            description="Directory/file and DNS subdomain brute-force tool",
            category="fuzzing",
            binary="gobuster",
            commands={
                "dir": ToolCommand(
                    name="dir",
                    description="Directory and file brute-forcing",
                    command_template="gobuster dir -u {target} -w /usr/share/wordlists/dirb/common.txt -o {output} -j",
                    output_format="json",
                ),
            },
        ))

        # ── Dalfox ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="dalfox",
            description="Automated XSS vulnerability detection",
            category="vuln-scan",
            binary="dalfox",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Scan for XSS vulnerabilities",
                    command_template="dalfox url {target} --output {output}",
                    output_format="text",
                ),
            },
        ))

        # ── Commix ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="commix",
            description="Automated command injection exploitation",
            category="exploit",
            binary="commix",
            commands={
                "test": ToolCommand(
                    name="test",
                    description="Test URL for command injection vulnerabilities",
                    command_template="commix -u {target} --batch --output-dir={output}",
                    output_format="text",
                ),
            },
        ))

        # ── Prowler ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="prowler",
            description="Cloud security auditing (AWS, Azure, GCP)",
            category="analysis",
            binary="prowler",
            commands={
                "audit": ToolCommand(
                    name="audit",
                    description="Run cloud security audit against a provider",
                    command_template="prowler {target} --json-dir {output}",
                    output_format="json",
                ),
            },
        ))

        # ── bloodhound-python ─────────────────────────────────────────
        self.register(SecurityTool(
            name="bloodhound-python",
            description="BloodHound AD collector (ingest LDAP data into Neo4j)",
            category="recon",
            binary="bloodhound-python",
            commands={
                "collect": ToolCommand(
                    name="collect",
                    description="Collect Active Directory data for BloodHound",
                    command_template="bloodhound-python -d {target} --json --outputdir {output}",
                    output_format="json",
                ),
            },
        ))

        # ── CrackMapExec ──────────────────────────────────────────────
        self.register(SecurityTool(
            name="crackmapexec",
            description="Active Directory post-exploitation and assessment toolkit",
            category="exploit",
            binary="crackmapexec",
            commands={
                "smb": ToolCommand(
                    name="smb",
                    description="SMB enumeration and exploitation",
                    command_template="crackmapexec smb {target} --json {output}",
                    output_format="json",
                ),
            },
        ))

        # ── exiftool ──────────────────────────────────────────────────
        self.register(SecurityTool(
            name="exiftool",
            description="Read and write file metadata (EXIF, IPTC, XMP)",
            category="analysis",
            binary="exiftool",
            commands={
                "read": ToolCommand(
                    name="read",
                    description="Extract metadata from a file",
                    command_template="exiftool -json {target} > {output}",
                    output_format="json",
                ),
            },
        ))

        # ── searchsploit ─────────────────────────────────────────────
        self.register(SecurityTool(
            name="searchsploit",
            description="ExploitDB CLI — search for public exploits",
            category="analysis",
            binary="searchsploit",
            commands={
                "search": ToolCommand(
                    name="search",
                    description="Search ExploitDB for exploits matching a keyword",
                    command_template="searchsploit --json {target} > {output}",
                    output_format="json",
                ),
            },
        ))

        # ══════════════════════════════════════════════════════════════
        # New tools added from Iteration 4/5 research
        # ══════════════════════════════════════════════════════════════

        # ── theHarvester ──────────────────────────────────────────────
        self.register(SecurityTool(
            name="theHarvester",
            description="OSINT email, subdomain, and user enumeration",
            category="recon",
            binary="theHarvester",
            commands={
                "enumerate": ToolCommand(
                    name="enumerate",
                    description="Gather emails, subdomains, and hosts from public sources",
                    command_template="theHarvester -d {target} -b all -f {output}",
                    output_format="json",
                ),
            },
        ))

        # ── Recon-ng ─────────────────────────────────────────────────
        self.register(SecurityTool(
            name="recon-ng",
            description="Web reconnaissance and OSINT automation framework",
            category="recon",
            binary="recon-ng",
            commands={
                "workspace": ToolCommand(
                    name="workspace",
                    description="Run a Recon-ng workspace with an automated resource script",
                    command_template="recon-ng -w {target} --no-version-check -x 'marketplace install all; exit'",
                    output_format="text",
                ),
            },
        ))

        # ── dnstwist ─────────────────────────────────────────────────
        self.register(SecurityTool(
            name="dnstwist",
            description="Domain typosquatting and homograph attack detection",
            category="recon",
            binary="dnstwist",
            commands={
                "scan": ToolCommand(
                    name="scan",
                    description="Generate domain variations and check for squatting",
                    command_template="dnstwist --json {target} -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ── Volatility 3 ─────────────────────────────────────────────
        self.register(SecurityTool(
            name="volatility3",
            description="Advanced memory forensics framework (Python 3)",
            category="analysis",
            binary="vol",
            commands={
                "pslist": ToolCommand(
                    name="pslist",
                    description="List running processes from a memory dump",
                    command_template="vol -f {target} windows.pslist --output json > {output}",
                    output_format="json",
                ),
            },
        ))

        # ── tshark ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="tshark",
            description="CLI packet capture and analysis (Wireshark's CLI)",
            category="analysis",
            binary="tshark",
            commands={
                "capture": ToolCommand(
                    name="capture",
                    description="Capture and print live or saved packet data in JSON",
                    command_template="tshark -r {target} -T json > {output}",
                    output_format="json",
                ),
            },
        ))

        # ── Sleuth Kit ───────────────────────────────────────────────
        self.register(SecurityTool(
            name="sleuthkit",
            description="Disk image forensic analysis CLI tools",
            category="analysis",
            binary="fls",
            commands={
                "ls": ToolCommand(
                    name="ls",
                    description="List files and directories in a disk image",
                    command_template="fls -r -m / {target} > {output}",
                    output_format="text",
                ),
            },
        ))

        # ── docker-bench-security ─────────────────────────────────────
        self.register(SecurityTool(
            name="docker-bench-security",
            description="CIS Docker benchmark — host and container configuration audit",
            category="vuln-scan",
            binary="docker-bench-security",
            commands={
                "audit": ToolCommand(
                    name="audit",
                    description="Run CIS Docker benchmark checks",
                    command_template="docker-bench-security -o {output}",
                    output_format="json",
                ),
            },
        ))

        # ══════════════════════════════════════════════════════════════
        # Air-gapped sandbox tools (run with --network none).
        # Static/dynamic binary analysis (binary-sandbox) + exploit
        # validation (vuln-sandbox). These must never touch the network.
        # ══════════════════════════════════════════════════════════════

        # ── radare2 ───────────────────────────────────────────────────
        self.register(SecurityTool(
            name="radare2",
            description="Reverse-engineering framework (disassembly, analysis)",
            category="analysis",
            binary="r2",
            sandbox=True,
            commands={
                "analyze": ToolCommand(
                    name="analyze",
                    description="Auto-analyze a binary and dump info/imports/strings",
                    command_template="r2 -q -c 'aaa; ij; iij; izj' -e bin.cache=true {target} > {output}",
                    output_format="json",
                ),
            },
        ))

        # ── capa ──────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="capa",
            description="Detect capabilities in executables (ATT&CK/MBC mapping)",
            category="analysis",
            binary="capa",
            sandbox=True,
            commands={
                "analyze": ToolCommand(
                    name="analyze",
                    description="Identify capabilities of a binary as JSON",
                    command_template="capa -j {target} > {output}",
                    output_format="json",
                ),
            },
        ))

        # ── strace ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="strace",
            description="Syscall tracer for dynamic analysis (detonation)",
            category="analysis",
            binary="strace",
            sandbox=True,
            commands={
                "trace": ToolCommand(
                    name="trace",
                    description="Trace syscalls of a sample (network blocked at runtime)",
                    command_template="strace -f -o {output} {target}",
                    output_format="text",
                ),
            },
        ))

        # ── ltrace ────────────────────────────────────────────────────
        self.register(SecurityTool(
            name="ltrace",
            description="Library-call tracer for dynamic analysis",
            category="analysis",
            binary="ltrace",
            sandbox=True,
            commands={
                "trace": ToolCommand(
                    name="trace",
                    description="Trace library calls of a sample",
                    command_template="ltrace -f -o {output} {target}",
                    output_format="text",
                ),
            },
        ))

        # ── Metasploit (exploit validation in vuln-sandbox) ───────────
        self.register(SecurityTool(
            name="metasploit",
            description="Exploit validation via msfconsole resource scripts",
            category="exploit",
            binary="msfconsole",
            sandbox=True,
            commands={
                "resource": ToolCommand(
                    name="resource",
                    description="Run a Metasploit resource (.rc) script against a target",
                    command_template="msfconsole -q -r {rules} -o {output}",
                    output_format="text",
                ),
            },
        ))

        logger.info(
            "Registered %d default security tools", len(self._tools)
        )
