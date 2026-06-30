"""Error type definitions.

Mirrors apps/worker/src/types/errors.ts
"""

from dataclasses import dataclass
from typing import Any, Literal


PentestErrorType = Literal[
    "config", "network", "tool", "prompt",
    "filesystem", "validation", "billing", "unknown",
]

PentestErrorContext = dict[str, Any]


class ErrorCode:
    """Specific error codes for reliable classification."""
    # Config
    CONFIG_NOT_FOUND = "CONFIG_NOT_FOUND"
    CONFIG_VALIDATION_FAILED = "CONFIG_VALIDATION_FAILED"
    CONFIG_PARSE_ERROR = "CONFIG_PARSE_ERROR"
    # Agent execution
    AGENT_EXECUTION_FAILED = "AGENT_EXECUTION_FAILED"
    OUTPUT_VALIDATION_FAILED = "OUTPUT_VALIDATION_FAILED"
    # Billing
    API_RATE_LIMITED = "API_RATE_LIMITED"
    SPENDING_CAP_REACHED = "SPENDING_CAP_REACHED"
    INSUFFICIENT_CREDITS = "INSUFFICIENT_CREDITS"
    # Git
    GIT_CHECKPOINT_FAILED = "GIT_CHECKPOINT_FAILED"
    GIT_ROLLBACK_FAILED = "GIT_ROLLBACK_FAILED"
    # Prompt
    PROMPT_LOAD_FAILED = "PROMPT_LOAD_FAILED"
    # Validation
    DELIVERABLE_NOT_FOUND = "DELIVERABLE_NOT_FOUND"
    # Preflight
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
