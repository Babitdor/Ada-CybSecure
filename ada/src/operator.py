"""The ADA Operator — the conversational orchestrator behind the TUI.

A single deepagents agent that the operator talks to in natural language. It
plans, asks for approval, runs the sandboxed tools, reasons over the engagement
attack graph, and recalls durable memory. It keeps conversational state via a
checkpointer keyed on the engagement, so a "yes" continues a proposed plan.

(Per the MVP scope, approval is conversational; delegating to the 13 specialist
agents as subagents and per-tool HITL interrupts are later refinements.)
"""

from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from deepagents import create_deep_agent

from ada.src.agent import _resolve_model
from ada.src.backends import create_shannon_backend
from ada.src.middleware import AuditMiddleware
from ada.src.services.prompt_manager import load_prompt
from ada.src.tools.agent_tools import build_tools
from ada.src.types.audit import SessionMetadata

logger = logging.getLogger(__name__)

__all__ = ["create_operator", "stream_operator", "OPERATOR_TOOLS"]

OPERATOR_TOOLS = [
    "run_security_tool",
    "import_scan",
    "cve_lookup",
    "mitre_lookup",
    "query_attack_graph",
    "memory_search",
]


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
        interrupt_on=interrupt_on,
    )


async def stream_operator(
    agent: Any,
    message: str,
    *,
    thread_id: str,
    engagement=None,
) -> AsyncIterator[dict]:
    """Drive one operator turn, yielding UI-friendly events.

    Yields dicts: {"kind": "tool_start"|"tool_end"|"token"|"message"|"error", ...}.
    After the turn, syncs the graph into durable memory (best-effort).
    """
    config = {"configurable": {"thread_id": thread_id}}
    inp = {"messages": [{"role": "user", "content": message}]}

    try:
        async for event in agent.astream_events(inp, config, version="v2"):
            etype = event.get("event")
            name = event.get("name", "")
            if etype == "on_tool_start":
                yield {"kind": "tool_start", "tool": name,
                       "input": event.get("data", {}).get("input")}
            elif etype == "on_tool_end":
                out = event.get("data", {}).get("output")
                yield {"kind": "tool_end", "tool": name, "output": _short(out)}
            elif etype == "on_chat_model_stream":
                chunk = event.get("data", {}).get("chunk")
                text = getattr(chunk, "content", "") if chunk is not None else ""
                if isinstance(text, list):  # content blocks
                    text = "".join(b.get("text", "") for b in text if isinstance(b, dict))
                if text:
                    yield {"kind": "token", "text": text}
    except Exception as exc:
        logger.exception("operator turn failed")
        yield {"kind": "error", "error": str(exc)}
        return

    # Best-effort: refresh durable memory from the (possibly updated) graph.
    if engagement is not None:
        try:
            import asyncio

            from ada.src.memory import MemoryStore

            store = MemoryStore()
            if store.enabled:
                await asyncio.to_thread(store.sync, engagement.load_graph(), engagement.name)
            store.close()
        except Exception as exc:
            logger.debug("memory sync skipped: %s", exc)

    yield {"kind": "message", "text": "[turn complete]"}


def _short(value: Any, limit: int = 500) -> str:
    s = str(value)
    return s if len(s) <= limit else s[:limit] + "…"
