"""Shared turn-driving helper for deepagents-compiled graphs.

Used by the operator (TUI chat), standalone specialist agents, and the
pipeline's exploit phase so interrupt (HITL) detection and resume are
implemented once, correctly, instead of three times.
"""

from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from langgraph.types import Command

logger = logging.getLogger(__name__)

__all__ = ["astream_agent_turn", "build_resume_command"]


async def astream_agent_turn(
    agent: Any,
    input_or_command: Any,
    *,
    config: dict,
) -> AsyncIterator[dict]:
    """Drive one turn of a compiled deepagents graph, yielding UI events.

    Yields ``{"kind": "token"|"tool_start"|"tool_end"|"tool_output"}`` while the
    turn runs, then a terminal event: ``{"kind": "approval_required", "request": <HITLRequest>}``
    if the run paused on an interrupt, or ``{"kind": "message", "text": "..."}``
    if it completed normally. Never raises — failures become ``{"kind": "error"}``.

    ``tool_output`` events carry live subprocess output while a tool runs:
    ``{"kind": "tool_output", "tool": <name>, "stream": "out"|"err", "text": <line>}``.
    They are only produced when the agent's tool wrapper streams (see
    :func:`ada.src.tools.agent_tools.run_security_tool_streaming`); a buffered
    tool emits its whole output as one ``tool_end`` instead.
    """
    try:
        async for event in agent.astream_events(input_or_command, config, version="v2"):
            etype = event.get("event")
            name = event.get("name", "")
            if etype == "on_tool_start":
                yield {"kind": "tool_start", "tool": name, "id": event.get("run_id", ""),
                       "input": event.get("data", {}).get("input")}
            elif etype == "on_tool_end":
                out = event.get("data", {}).get("output")
                # ToolMessage → its content, not the repr of the whole message.
                yield {"kind": "tool_end", "tool": name, "id": event.get("run_id", ""),
                       "output": _short(getattr(out, "content", out))}
            elif etype == "on_custom_event":
                # The streaming tool wrapper publishes live output lines here.
                if name == "tool_output":
                    data = event.get("data", {})
                    yield {"kind": "tool_output", "tool": data.get("tool", ""),
                           "stream": data.get("stream", "out"), "text": data.get("text", "")}
            elif etype == "on_chat_model_stream":
                chunk = event.get("data", {}).get("chunk")
                text = getattr(chunk, "content", "") if chunk is not None else ""
                if isinstance(text, list):  # content blocks
                    text = "".join(b.get("text", "") for b in text if isinstance(b, dict))
                if text:
                    yield {"kind": "token", "text": text}
    except Exception as exc:
        logger.exception("agent turn failed")
        yield {"kind": "error", "error": str(exc)}
        return

    # astream_events doesn't surface interrupts as their own event — GraphInterrupt
    # is caught inside the pregel loop, not re-raised to the caller. Detect it by
    # inspecting the persisted state after the stream ends.
    state = await agent.aget_state(config)
    if state.next and state.interrupts:
        yield {"kind": "approval_required", "request": state.interrupts[0].value}
        return

    yield {"kind": "message", "text": "[turn complete]"}


def build_resume_command(decisions: list[dict]) -> Command:
    """Build the resume ``Command`` for a pending HITL interrupt.

    decisions: one ``{"type": "approve"}`` / ``{"type": "reject", ...}`` /
    ``{"type": "edit", "edited_action": {...}}`` per pending action request,
    in the same order as the original ``HITLRequest["action_requests"]``.
    """
    return Command(resume={"decisions": decisions})


def _short(value: Any, limit: int = 500) -> str:
    s = str(value)
    return s if len(s) <= limit else s[:limit] + "…"
