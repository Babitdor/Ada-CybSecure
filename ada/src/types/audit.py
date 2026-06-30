"""Audit system type definitions.

Mirrors apps/worker/src/types/audit.ts
"""

from dataclasses import dataclass, field
from typing import Any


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
