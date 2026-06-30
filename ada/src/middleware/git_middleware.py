"""GitMiddleware — checkpoint before execution, rollback on failure, commit on success.

Mirrors the git lifecycle in apps/worker/src/services/agent-execution.ts
"""

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse

from ada.src.services.git_manager import (
    commit_git_success,
    create_git_checkpoint,
    rollback_git_workspace,
)


class GitMiddleware(AgentMiddleware):
    """Auto-checkpoints before agent runs, rolls back on failure, commits on success."""

    tools = []

    def __init__(self, repo_path: str, deliverables_path: str, agent_name: str):
        self.repo_path = repo_path
        self.deliverables_path = deliverables_path
        self.agent_name = agent_name
        self._checkpoint_hash: str | None = None
        self._attempt_number: int = 1

    @property
    def system_prompt(self) -> str:
        return ""

    def set_attempt_number(self, attempt: int) -> None:
        self._attempt_number = attempt

    async def transform_request(self, request: ModelRequest) -> ModelRequest:
        """Create git checkpoint before execution."""

        # Create checkpoint via a mock logger
        class _Logger:
            def info(self, msg): pass
            def warn(self, msg): pass

        self._checkpoint_hash = await create_git_checkpoint(
            self.repo_path, self.agent_name, self._attempt_number, _Logger()
        )
        return request

    async def transform_response(self, response: ModelResponse) -> ModelResponse:
        """Commit on success, rollback on failure."""

        class _Logger:
            def info(self, msg): pass
            def warn(self, msg): pass

        # Check if response indicates failure
        if hasattr(response, 'error') and response.error:
            await rollback_git_workspace(
                self.repo_path, f"{self.agent_name} failed: {response.error}", _Logger()
            )
        else:
            await commit_git_success(self.repo_path, self.agent_name, _Logger())

        return response
