"""Error classification, recovery strategies, and tool alternatives.

Extracted and adapted from HexStrike AI v6.0's IntelligentErrorHandler.

Provides automatic error classification from tool stderr/stdout, ranked
recovery strategies (retry with backoff, switch to alternative tool, adjust
parameters, escalate to human), and tool-alternative lookup.

Usage::

    recovery = ErrorRecovery()
    error_type = recovery.classify_error(stderr, exit_code)
    plan = recovery.get_recovery_plan(error_type)
    alt = recovery.suggest_alternative("nmap")  # → "rustscan"
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)

__all__ = [
    "ErrorType",
    "RecoveryAction",
    "RecoveryStrategy",
    "ErrorRecovery",
]


# ── Enums ──────────────────────────────────────────────────────────────


class ErrorType(Enum):
    """Classification of a tool-execution error."""

    TIMEOUT = "timeout"
    PERMISSION_DENIED = "permission_denied"
    NETWORK_UNREACHABLE = "network_unreachable"
    RATE_LIMITED = "rate_limited"
    TOOL_NOT_FOUND = "tool_not_found"
    INVALID_PARAMETERS = "invalid_parameters"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    AUTHENTICATION_FAILED = "authentication_failed"
    TARGET_UNREACHABLE = "target_unreachable"
    PARSING_ERROR = "parsing_error"
    UNKNOWN = "unknown"


class RecoveryAction(Enum):
    """Types of recovery action that can be taken after a failure."""

    RETRY_WITH_BACKOFF = "retry_with_backoff"
    RETRY_WITH_REDUCED_SCOPE = "retry_with_reduced_scope"
    SWITCH_TO_ALTERNATIVE_TOOL = "switch_to_alternative_tool"
    ADJUST_PARAMETERS = "adjust_parameters"
    ESCALATE_TO_HUMAN = "escalate_to_human"
    GRACEFUL_DEGRADATION = "graceful_degradation"
    ABORT_OPERATION = "abort_operation"


# ── Data types ──────────────────────────────────────────────────────────


@dataclass
class RecoveryStrategy:
    """A single recovery strategy with its configuration."""

    action: RecoveryAction
    parameters: dict[str, Any] = field(default_factory=dict)
    max_attempts: int = 1
    backoff_multiplier: float = 1.0
    success_probability: float = 0.5
    estimated_time: int = 30  # seconds


# ── Error Recovery Engine ──────────────────────────────────────────────


class ErrorRecovery:
    """Classifies tool errors and provides ranked recovery strategies.

    Uses regex-based pattern matching on stderr/stdout to determine the
    error type, then returns a prioritised list of recovery strategies
    (retry, alternative tool, parameter adjustment, human escalation).

    Also maintains a mapping of tool → equivalent alternatives for
    fallback when a tool is unavailable or keeps failing.
    """

    def __init__(self) -> None:
        self._error_patterns = self._init_error_patterns()
        self._recovery_strategies = self._init_recovery_strategies()
        self._tool_alternatives = self._init_tool_alternatives()
        self._parameter_adjustments = self._init_parameter_adjustments()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def classify_error(self, stderr: str, exit_code: int = -1) -> ErrorType:
        """Classify a tool error from its stderr output and exit code.

        Args:
            stderr: The stderr (and optionally stdout) output from the tool.
            exit_code: The process exit code.

        Returns:
            The classified :class:`ErrorType`.
        """
        text = (stderr or "").lower()

        # Exit-code heuristics.
        if exit_code in (124, 137):
            return ErrorType.TIMEOUT
        if exit_code in (126, 127):
            return ErrorType.TOOL_NOT_FOUND

        # Regex pattern matching.
        for pattern, error_type in self._error_patterns.items():
            if re.search(pattern, text, re.IGNORECASE):
                return error_type

        return ErrorType.UNKNOWN

    def get_recovery_plan(self, error_type: ErrorType) -> list[RecoveryStrategy]:
        """Return a ranked list of recovery strategies for *error_type*.

        Strategies are ordered by descending success probability. Returns
        a single ABORT_OPERATION strategy for unknown error types.
        """
        return self._recovery_strategies.get(
            error_type,
            [
                RecoveryStrategy(
                    action=RecoveryAction.ABORT_OPERATION,
                    parameters={"reason": "No recovery strategy for this error type"},
                    success_probability=0.0,
                    estimated_time=0,
                )
            ],
        )

    def suggest_alternative(self, tool: str) -> str | None:
        """Return the first available alternative for *tool*, or ``None``."""
        alternatives = self._tool_alternatives.get(tool)
        if not alternatives:
            return None
        return alternatives[0]

    def adjust_parameters(
        self,
        tool: str,
        error_type: ErrorType,
        original_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return adjusted parameters for *tool* given the *error_type*.

        Merges tool+error-specific adjustments over *original_params*.
        Falls back to generic adjustments when no tool-specific ones exist.
        """
        params = dict(original_params or {})
        adjustments = self._parameter_adjustments.get(tool, {}).get(error_type, {})

        if not adjustments:
            # Generic fallback adjustments.
            if error_type == ErrorType.TIMEOUT:
                adjustments = {"timeout": "60", "threads": "5"}
            elif error_type == ErrorType.RATE_LIMITED:
                adjustments = {"delay": "2s", "threads": "3"}
            elif error_type == ErrorType.RESOURCE_EXHAUSTED:
                adjustments = {"threads": "3", "memory_limit": "1G"}

        params.update(adjustments)
        return params

    # ------------------------------------------------------------------
    # Internal data initialisers
    # ------------------------------------------------------------------

    @staticmethod
    def _init_error_patterns() -> dict[str, ErrorType]:
        """Regex patterns → ErrorType mapping."""
        return {
            # Timeout
            r"timeout|timed out|connection timeout|read timeout": ErrorType.TIMEOUT,
            r"operation timed out|command timeout": ErrorType.TIMEOUT,
            # Permission
            r"permission denied|access denied|forbidden|not authorized": ErrorType.PERMISSION_DENIED,
            r"sudo required|root required|insufficient privileges": ErrorType.PERMISSION_DENIED,
            # Network
            r"network unreachable|host unreachable|no route to host": ErrorType.NETWORK_UNREACHABLE,
            r"connection refused|connection reset|network error": ErrorType.NETWORK_UNREACHABLE,
            # Rate limiting
            r"rate limit|too many requests|throttled|429": ErrorType.RATE_LIMITED,
            r"request limit exceeded|quota exceeded": ErrorType.RATE_LIMITED,
            # Tool not found
            r"command not found|no such file or directory|not found": ErrorType.TOOL_NOT_FOUND,
            r"executable not found|binary not found": ErrorType.TOOL_NOT_FOUND,
            # Invalid parameters
            r"invalid argument|invalid option|unknown option": ErrorType.INVALID_PARAMETERS,
            r"bad parameter|invalid parameter|syntax error": ErrorType.INVALID_PARAMETERS,
            # Resource exhaustion
            r"out of memory|memory error|disk full|no space left": ErrorType.RESOURCE_EXHAUSTED,
            r"resource temporarily unavailable|too many open files": ErrorType.RESOURCE_EXHAUSTED,
            # Authentication
            r"authentication failed|login failed|invalid credentials": ErrorType.AUTHENTICATION_FAILED,
            r"unauthorized|invalid token|expired token": ErrorType.AUTHENTICATION_FAILED,
            # Target unreachable
            r"target unreachable|target not responding|target down": ErrorType.TARGET_UNREACHABLE,
            r"host not found|dns resolution failed": ErrorType.TARGET_UNREACHABLE,
            # Parsing
            r"parse error|parsing failed|invalid format|malformed": ErrorType.PARSING_ERROR,
            r"json decode error|xml parse error|invalid json": ErrorType.PARSING_ERROR,
        }

    @staticmethod
    def _init_recovery_strategies() -> dict[ErrorType, list[RecoveryStrategy]]:
        """Per-error-type ranked recovery strategies."""
        return {
            ErrorType.TIMEOUT: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 5, "max_delay": 60},
                    max_attempts=3,
                    backoff_multiplier=2.0,
                    success_probability=0.7,
                    estimated_time=30,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_REDUCED_SCOPE,
                    parameters={"reduce_threads": True, "reduce_timeout": True},
                    max_attempts=2,
                    success_probability=0.8,
                    estimated_time=45,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"prefer_faster_tools": True},
                    success_probability=0.6,
                    estimated_time=60,
                ),
            ],
            ErrorType.PERMISSION_DENIED: [
                RecoveryStrategy(
                    action=RecoveryAction.ESCALATE_TO_HUMAN,
                    parameters={"message": "Privilege escalation required", "urgency": "medium"},
                    success_probability=0.9,
                    estimated_time=300,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"require_no_privileges": True},
                    success_probability=0.5,
                    estimated_time=30,
                ),
            ],
            ErrorType.NETWORK_UNREACHABLE: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 10, "max_delay": 120},
                    max_attempts=3,
                    backoff_multiplier=2.0,
                    success_probability=0.6,
                    estimated_time=60,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"prefer_offline_tools": True},
                    success_probability=0.4,
                    estimated_time=30,
                ),
            ],
            ErrorType.RATE_LIMITED: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 30, "max_delay": 300},
                    max_attempts=5,
                    backoff_multiplier=1.5,
                    success_probability=0.9,
                    estimated_time=180,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.ADJUST_PARAMETERS,
                    parameters={"reduce_rate": True, "increase_delays": True},
                    max_attempts=2,
                    success_probability=0.8,
                    estimated_time=120,
                ),
            ],
            ErrorType.TOOL_NOT_FOUND: [
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"find_equivalent": True},
                    success_probability=0.7,
                    estimated_time=15,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.ESCALATE_TO_HUMAN,
                    parameters={"message": "Tool installation required", "urgency": "low"},
                    success_probability=0.9,
                    estimated_time=600,
                ),
            ],
            ErrorType.INVALID_PARAMETERS: [
                RecoveryStrategy(
                    action=RecoveryAction.ADJUST_PARAMETERS,
                    parameters={"use_defaults": True, "remove_invalid": True},
                    max_attempts=3,
                    success_probability=0.8,
                    estimated_time=10,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"simpler_interface": True},
                    success_probability=0.6,
                    estimated_time=30,
                ),
            ],
            ErrorType.RESOURCE_EXHAUSTED: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_REDUCED_SCOPE,
                    parameters={"reduce_memory": True, "reduce_threads": True},
                    max_attempts=2,
                    success_probability=0.7,
                    estimated_time=60,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 60, "max_delay": 300},
                    max_attempts=2,
                    backoff_multiplier=2.0,
                    success_probability=0.5,
                    estimated_time=180,
                ),
            ],
            ErrorType.AUTHENTICATION_FAILED: [
                RecoveryStrategy(
                    action=RecoveryAction.ESCALATE_TO_HUMAN,
                    parameters={"message": "Authentication credentials required", "urgency": "high"},
                    success_probability=0.9,
                    estimated_time=300,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"no_auth_required": True},
                    success_probability=0.4,
                    estimated_time=30,
                ),
            ],
            ErrorType.TARGET_UNREACHABLE: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 15, "max_delay": 180},
                    max_attempts=3,
                    backoff_multiplier=2.0,
                    success_probability=0.6,
                    estimated_time=90,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.GRACEFUL_DEGRADATION,
                    parameters={"skip_target": True, "continue_with_others": True},
                    success_probability=1.0,
                    estimated_time=5,
                ),
            ],
            ErrorType.PARSING_ERROR: [
                RecoveryStrategy(
                    action=RecoveryAction.ADJUST_PARAMETERS,
                    parameters={"change_output_format": True, "add_parsing_flags": True},
                    max_attempts=2,
                    success_probability=0.7,
                    estimated_time=20,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL,
                    parameters={"better_output_format": True},
                    success_probability=0.6,
                    estimated_time=30,
                ),
            ],
            ErrorType.UNKNOWN: [
                RecoveryStrategy(
                    action=RecoveryAction.RETRY_WITH_BACKOFF,
                    parameters={"initial_delay": 5, "max_delay": 30},
                    max_attempts=2,
                    backoff_multiplier=2.0,
                    success_probability=0.3,
                    estimated_time=45,
                ),
                RecoveryStrategy(
                    action=RecoveryAction.ESCALATE_TO_HUMAN,
                    parameters={"message": "Unknown error encountered", "urgency": "medium"},
                    success_probability=0.9,
                    estimated_time=300,
                ),
            ],
        }

    @staticmethod
    def _init_tool_alternatives() -> dict[str, list[str]]:
        """Tool → list of equivalent alternatives."""
        return {
            # Network scanning
            "nmap": ["rustscan", "masscan", "zmap"],
            "rustscan": ["nmap", "masscan"],
            "masscan": ["nmap", "rustscan", "zmap"],
            # Directory / file discovery
            "gobuster": ["feroxbuster", "dirsearch", "ffuf", "dirb"],
            "feroxbuster": ["gobuster", "dirsearch", "ffuf"],
            "dirsearch": ["gobuster", "feroxbuster", "ffuf"],
            "ffuf": ["gobuster", "feroxbuster", "dirsearch"],
            # Vulnerability scanning
            "nuclei": ["jaeles", "nikto", "w3af"],
            "jaeles": ["nuclei", "nikto"],
            "nikto": ["nuclei", "jaeles", "w3af"],
            # Web crawling
            "katana": ["gau", "waybackurls", "hakrawler"],
            "gau": ["katana", "waybackurls", "hakrawler"],
            "waybackurls": ["gau", "katana", "hakrawler"],
            # Parameter discovery
            "arjun": ["paramspider", "x8", "ffuf"],
            "paramspider": ["arjun", "x8"],
            "x8": ["arjun", "paramspider"],
            # SQL injection
            "sqlmap": ["sqlninja", "jsql-injection"],
            # XSS testing
            "dalfox": ["xsser", "xsstrike"],
            # Subdomain enumeration
            "subfinder": ["amass", "assetfinder", "findomain"],
            "amass": ["subfinder", "assetfinder", "findomain"],
            "assetfinder": ["subfinder", "amass", "findomain"],
            # Cloud security
            "prowler": ["scout-suite", "cloudmapper"],
            "scout-suite": ["prowler", "cloudmapper"],
            # Container security
            "trivy": ["clair", "docker-bench-security"],
            "clair": ["trivy", "docker-bench-security"],
            # Binary analysis
            "ghidra": ["radare2", "ida", "binary-ninja"],
            "radare2": ["ghidra", "objdump", "gdb"],
            "gdb": ["radare2", "lldb"],
            # Exploitation
            "pwntools": ["ropper", "ropgadget"],
            "ropper": ["ropgadget", "pwntools"],
            "ropgadget": ["ropper", "pwntools"],
        }

    @staticmethod
    def _init_parameter_adjustments() -> dict[str, dict[ErrorType, dict[str, Any]]]:
        """Per-tool, per-error-type parameter adjustments."""
        return {
            "nmap": {
                ErrorType.TIMEOUT: {"timing": "-T2", "reduce_ports": True},
                ErrorType.RATE_LIMITED: {"timing": "-T1", "delay": "1000ms"},
                ErrorType.RESOURCE_EXHAUSTED: {"max_parallelism": "10"},
            },
            "gobuster": {
                ErrorType.TIMEOUT: {"threads": "10", "timeout": "30s"},
                ErrorType.RATE_LIMITED: {"threads": "5", "delay": "1s"},
                ErrorType.RESOURCE_EXHAUSTED: {"threads": "5"},
            },
            "nuclei": {
                ErrorType.TIMEOUT: {"concurrency": "10", "timeout": "30"},
                ErrorType.RATE_LIMITED: {"rate-limit": "10", "concurrency": "5"},
                ErrorType.RESOURCE_EXHAUSTED: {"concurrency": "5"},
            },
            "feroxbuster": {
                ErrorType.TIMEOUT: {"threads": "10", "timeout": "30"},
                ErrorType.RATE_LIMITED: {"threads": "5", "rate-limit": "10"},
                ErrorType.RESOURCE_EXHAUSTED: {"threads": "5"},
            },
            "ffuf": {
                ErrorType.TIMEOUT: {"threads": "10", "timeout": "30"},
                ErrorType.RATE_LIMITED: {"threads": "5", "rate": "10"},
                ErrorType.RESOURCE_EXHAUSTED: {"threads": "5"},
            },
        }
