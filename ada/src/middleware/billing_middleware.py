"""BillingMiddleware — detects spending cap and billing issues.

Mirrors the billing detection in apps/worker/src/services/agent-execution.ts
"""

import re

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse


# Patterns that indicate spending cap or billing issues
_BILLING_PATTERNS = [
    re.compile(r"spending limit", re.IGNORECASE),
    re.compile(r"spending cap", re.IGNORECASE),
    re.compile(r"insufficient.*(?:credit|fund|quota)", re.IGNORECASE),
    re.compile(r"rate limit|too many requests|429", re.IGNORECASE),
    re.compile(r"billing", re.IGNORECASE),
    re.compile(r"account.*suspend", re.IGNORECASE),
    re.compile(r"model unavailable", re.IGNORECASE),
]

_MAX_TURNS_WITHOUT_CONTENT = 2
_ZERO_COST_THRESHOLD = 0.001


class BillingMiddleware(AgentMiddleware):
    """Detects spending cap and billing-related failures."""

    tools = []

    def __init__(self):
        self._turn_count: int = 0
        self._total_cost: float = 0.0

    @property
    def system_prompt(self) -> str:
        return ""

    def _check_billing_patterns(self, content: str) -> bool:
        """Check if content matches billing-related patterns."""
        for pattern in _BILLING_PATTERNS:
            if pattern.search(content):
                return True
        return False

    async def transform_request(self, request: ModelRequest) -> ModelRequest:
        return request

    async def transform_response(self, response: ModelResponse) -> ModelResponse:
        """Check for billing signals in the response."""
        if hasattr(response, 'content') and response.content:
            content = str(response.content) if not isinstance(response.content, str) else response.content

            # Check if turn count is too low and cost was zero (spending cap behavior)
            if self._turn_count <= _MAX_TURNS_WITHOUT_CONTENT and self._total_cost <= _ZERO_COST_THRESHOLD:
                if self._check_billing_patterns(content):
                    response.error = "Spending cap likely reached"
                    return response

        return response
