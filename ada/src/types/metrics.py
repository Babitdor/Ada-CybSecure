"""Agent metrics types.

Mirrors apps/worker/src/types/metrics.ts
"""

from dataclasses import dataclass


@dataclass
class AgentMetrics:
    duration_ms: int
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    num_turns: int | None = None
    model: str | None = None
