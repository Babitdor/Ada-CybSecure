"""ValidationMiddleware — validates agent output deliverables after execution.

Mirrors the validation logic in apps/worker/src/services/agent-execution.ts
"""

from pathlib import Path

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse


class ValidationMiddleware(AgentMiddleware):
    """Validates that expected deliverables exist after agent execution."""

    tools = []

    def __init__(self, agent_name: str, deliverable_filename: str, deliverables_path: str):
        self.agent_name = agent_name
        self.deliverable_filename = deliverable_filename
        self.deliverables_path = deliverables_path

    @property
    def system_prompt(self) -> str:
        return ""

    async def transform_request(self, request: ModelRequest) -> ModelRequest:
        return request

    async def transform_response(self, response: ModelResponse) -> ModelResponse:
        """Validate deliverable exists after execution."""
        deliverable_path = Path(self.deliverables_path) / self.deliverable_filename

        if deliverable_path.exists() and deliverable_path.stat().st_size > 0:
            return response

        # Deliverable not found — mark as validation failure
        response.error = f"Validation failed: deliverable {self.deliverable_filename} not found"
        return response
