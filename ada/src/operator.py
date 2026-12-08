"""The Nova-Secure operator — the conversational orchestrator behind the TUI.

A single deepagents agent that the operator talks to in natural language. It
plans, asks for approval, runs the sandboxed tools, reasons over the engagement
attack graph, and recalls durable memory. It keeps conversational state via a
checkpointer keyed on the engagement, so a "yes" continues a proposed plan.

Per-tool approval is a hard HITL gate (``OPERATOR_INTERRUPT_ON``), not just
conversational: the run pauses before intrusive tool calls and the TUI shows
an approve/reject prompt. Delegating to the 13 specialist agents as subagents
is a later refinement.
"""

from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from deepagents import create_deep_agent

from ada.src.agent import _resolve_model
from ada.src.agent_stream import astream_agent_turn, build_resume_command
from ada.src.backends import create_shannon_backend
from ada.src.middleware import AuditMiddleware
from ada.src.services.prompt_manager import load_prompt
from ada.src.tools.agent_tools import build_tools
from ada.src.types import SessionMetadata

logger = logging.getLogger(__name__)

__all__ = [
    "create_operator",
    "stream_operator",
    "resume_operator",
    "OPERATOR_TOOLS",
    "OPERATOR_INTERRUPT_ON",
]

OPERATOR_TOOLS = [
    "run_security_tool",
    "import_scan",
    "cve_lookup",
    "mitre_lookup",
    "query_attack_graph",
    "memory_search",
]

# The only intrusive tool the operator can call — everything else in
# OPERATOR_TOOLS is read-only/passive and stays auto-approved.
OPERATOR_INTERRUPT_ON: dict[str, bool] = {"run_security_tool": True}


async def create_operator(
    engagement,
    *,
    model_override: str | None = None,
    checkpointer: Any | None = None,
    interrupt_on: dict[str, bool] | None = None,
) -> object:
    """Build the compiled operator agent for an :class:`Engagement`."""
    workspace = engagement.workspace
    scope = engagement.scope

    graph = engagement.load_graph()
    graph_summary = graph.summary() if (graph.stats["hosts"] or graph.stats["vulnerabilities"]) \
        else "Nothing discovered yet — the engagement graph is empty."

    prompt = await load_prompt(
        "agents/operator",
        variables={
            "web_url": "",
            "repo_path": workspace,
            "ENGAGEMENT": engagement.name,
            "SCOPE": scope.describe(),
            "GRAPH_SUMMARY": graph_summary,
        },
    )

    session_metadata = SessionMetadata(id=engagement.name, web_url="", repo_path=workspace)
    audit = AuditMiddleware("operator", session_metadata)

    backend = create_shannon_backend(repo_path=workspace)
    tools = build_tools(OPERATOR_TOOLS, workspace, scope=scope)
    model = model_override or _resolve_model("large")

    return create_deep_agent(
        model=model,
        system_prompt=prompt,
        tools=tools,
        backend=backend,
        middleware=[audit],
        checkpointer=checkpointer,
        interrupt_on=interrupt_on if interrupt_on is not None else OPERATOR_INTERRUPT_ON,
    )


async def stream_operator(
    agent: Any,
    message: str,
    *,
    thread_id: str,
    engagement=None,
) -> AsyncIterator[dict]:
    """Drive one operator turn, yielding UI-friendly events.

    Yields dicts: {"kind": "tool_start"|"tool_end"|"token"|"approval_required"|"message"|"error", ...}.
    After a turn that completes (not one that pauses for approval), syncs the
    graph into durable memory (best-effort).
    """
    config = {"configurable": {"thread_id": thread_id}}
    inp = {"messages": [{"role": "user", "content": message}]}

    async for ev in astream_agent_turn(agent, inp, config=config):
        yield ev
        if ev["kind"] in ("approval_required", "error"):
            return

    await _sync_memory(engagement)


async def resume_operator(
    agent: Any,
    thread_id: str,
    decisions: list[dict],
    *,
    engagement=None,
) -> AsyncIterator[dict]:
    """Resume an operator turn that paused on an ``approval_required`` event.

    ``decisions`` is one ``{"type": "approve"|"reject"}`` dict per pending
    action request, in the same order the original request listed them.
    """
    config = {"configurable": {"thread_id": thread_id}}
    command = build_resume_command(decisions)

    async for ev in astream_agent_turn(agent, command, config=config):
        yield ev
        if ev["kind"] in ("approval_required", "error"):
            return

    await _sync_memory(engagement)


async def _sync_memory(engagement) -> None:
    """Best-effort: refresh durable memory from the (possibly updated) graph."""
    if engagement is None:
        return
    try:
        import asyncio

        from ada.src.memory import MemoryStore

        store = MemoryStore()
        if store.enabled:
            await asyncio.to_thread(store.sync, engagement.load_graph(), engagement.name)
        store.close()
    except Exception as exc:
        logger.debug("memory sync skipped: %s", exc)
