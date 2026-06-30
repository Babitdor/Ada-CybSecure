"""AuditMiddleware — logs agent execution to per-session audit files.

Mirrors the audit lifecycle in apps/worker/src/services/agent-execution.ts
"""

import time
from pathlib import Path

from langchain.agents.middleware.types import AgentMiddleware, ModelRequest, ModelResponse

from ada.src.types.audit import AgentEndResult, SessionMetadata


class AuditMiddleware(AgentMiddleware):
    """Logs agent execution start/end to audit session."""

    tools = []

    def __init__(self, agent_name: str, session_metadata: SessionMetadata, workflow_id: str | None = None):
        self.agent_name = agent_name
        self.session_metadata = session_metadata
        self.workflow_id = workflow_id
        self._start_time: float | None = None
        self._attempt_number: int = 1

        # Build audit paths
        audit_dir = session_metadata.output_path or "./workspaces"
        self._audit_path = Path(audit_dir) / session_metadata.id

    @property
    def system_prompt(self) -> str:
        return ""

    def set_attempt_number(self, attempt: int) -> None:
        self._attempt_number = attempt

    async def _ensure_audit_structure(self) -> None:
        """Create audit directory structure."""
        self._audit_path.mkdir(parents=True, exist_ok=True)
        (self._audit_path / "agents").mkdir(exist_ok=True)
        (self._audit_path / "prompts").mkdir(exist_ok=True)
        (self._audit_path / "deliverables").mkdir(exist_ok=True)

    async def _log_start(self) -> None:
        """Log agent start to audit."""
        await self._ensure_audit_structure()

        log_entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "type": "agent_start",
            "agent": self.agent_name,
            "attempt_number": self._attempt_number,
            "workflow_id": self.workflow_id,
        }

        log_path = self._audit_path / "workflow.log"
        with open(log_path, "a") as f:
            import json as _json
            f.write(_json.dumps(log_entry) + "\n")

    async def _log_end(self, end_result: AgentEndResult) -> None:
        """Log agent end to audit."""
        import json as _json
        log_entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "type": "agent_end",
            "agent": self.agent_name,
            "attempt_number": end_result.attempt_number,
            "duration_ms": end_result.duration_ms,
            "cost_usd": end_result.cost_usd,
            "success": end_result.success,
            "model": end_result.model,
            "error": end_result.error,
            "workflow_id": self.workflow_id,
        }

        log_path = self._audit_path / "workflow.log"
        with open(log_path, "a") as f:
            f.write(_json.dumps(log_entry) + "\n")

    async def transform_request(self, request: ModelRequest) -> ModelRequest:
        """Log agent start."""
        self._start_time = time.time()
        await self._log_start()
        return request

    async def transform_response(self, response: ModelResponse) -> ModelResponse:
        """Log agent end."""
        duration_ms = int((time.time() - (self._start_time or time.time())) * 1000)

        end_result = AgentEndResult(
            attempt_number=self._attempt_number,
            duration_ms=duration_ms,
            cost_usd=0.0,  # Deep agents costs tracked separately
            success=not (hasattr(response, 'error') and response.error),
            model=None,
            error=str(response.error) if hasattr(response, 'error') and response.error else None,
        )

        await self._log_end(end_result)
        return response
