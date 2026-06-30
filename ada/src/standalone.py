"""Standalone security-agent factory and runner.

Turns the PRD_1 specialist prompts (``ada/src/prompts/agents/*.txt``) into
individually invokable Deep Agents — the counterpart to the pipeline's
``create_agent`` / ``run_pipeline`` in :mod:`ada.src.agent` and
:mod:`ada.src.pipeline`, but for a single self-contained agent rather than the
5-phase web-pentest flow.

    from ada.src.standalone import run_standalone_agent
    result = await run_standalone_agent("reconnaissance", "example.com", "./engagement")
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, AsyncIterator

if TYPE_CHECKING:
    from ada.src.tools.scope import Scope

from deepagents import create_deep_agent

from ada.src.agent import _resolve_model
from ada.src.agent_stream import astream_agent_turn, build_resume_command
from ada.src.backends import create_shannon_backend
from ada.src.middleware import AuditMiddleware, ValidationMiddleware
from ada.src.services.prompt_manager import load_prompt
from ada.src.tools.agent_tools import build_tools
from ada.src.types.audit import SessionMetadata
from ada.src.types.standalone_agents import get_standalone_agent

__all__ = [
    "standalone_deliverables_dir",
    "create_standalone_agent",
    "run_standalone_agent",
    "stream_standalone_agent",
    "resume_standalone_agent",
]


def standalone_deliverables_dir(workspace: str) -> Path:
    """Deliverable directory for standalone agents: ``<workspace>/deliverables``.

    Matches the relative ``deliverables/...`` paths the agent prompts write to
    (the backend is rooted at ``workspace``).
    """
    return Path(workspace) / "deliverables"


async def create_standalone_agent(
    agent_name: str,
    target: str,
    workspace: str,
    *,
    session_metadata: SessionMetadata | None = None,
    workflow_id: str | None = None,
    model_override: str | None = None,
    checkpointer: Any | None = None,
    store=None,
    target_asn: str = "",
    target_cidr: str = "",
    interrupt_on: dict[str, bool] | None = None,
    scope: "Scope | None" = None,
    scope_domains: list[str] | None = None,
    scope_cidrs: list[str] | None = None,
    scope_all: bool = False,
) -> object:
    """Build a compiled Deep Agent for a single standalone specialist agent."""
    from ada.src.tools.scope import Scope

    agent_def = get_standalone_agent(agent_name)
    deliverables_path = str(standalone_deliverables_dir(workspace))

    # Authorization boundary: default to the target (+ its subdomains/IP),
    # widened by any explicit domains/CIDRs. ``scope_all`` disables enforcement.
    if scope is None:
        extra_cidrs = list(scope_cidrs or [])
        if target_cidr:
            extra_cidrs.append(target_cidr)
        scope = Scope.from_target(
            target,
            extra_domains=scope_domains,
            extra_cidrs=extra_cidrs,
            allow_all=scope_all,
        )

    prompt = await load_prompt(
        agent_def.prompt_template,
        variables={
            "web_url": target,
            "repo_path": workspace,
            "target_domain": target,
            "target_asn": target_asn,
            "target_cidr": target_cidr,
        },
    )

    # Make the expected output location explicit so ValidationMiddleware passes.
    prompt += (
        "\n\n## REQUIRED OUTPUT\n"
        f"When you finish, write your final deliverable to "
        f"`deliverables/{agent_def.deliverable_filename}` using the file tools. "
        "This file must exist and be non-empty for the run to be considered successful.\n"
        "\nYou can save important findings to /memories/ for persistence across agents."
    )

    if session_metadata is None:
        session_metadata = SessionMetadata(
            id=workflow_id or f"{agent_name}-{int(time.time())}",
            web_url=target,
            repo_path=workspace,
        )

    audit = AuditMiddleware(agent_name, session_metadata, workflow_id)
    validation = ValidationMiddleware(agent_name, agent_def.deliverable_filename, deliverables_path)

    backend = create_shannon_backend(repo_path=workspace, store=store)
    tools = build_tools(
        agent_def.tool_names, workspace, scope=scope,
        tor=getattr(agent_def, "requires_tor", False),
    )
    model = model_override or _resolve_model(agent_def.model_tier)

    # Human-in-the-loop: agents that run active/intrusive tooling pause for
    # approval before each security-tool execution (approvals are not cached).
    if interrupt_on is None and agent_def.requires_approval and "run_security_tool" in agent_def.tool_names:
        interrupt_on = {"run_security_tool": True}

    agent = create_deep_agent(
        model=model,
        system_prompt=prompt,
        tools=tools,
        backend=backend,
        middleware=[audit, validation],
        checkpointer=checkpointer,
        store=store,
        interrupt_on=interrupt_on,
    )
    return agent


async def run_standalone_agent(
    agent_name: str,
    target: str,
    workspace: str,
    *,
    model_override: str | None = None,
    workflow_id: str | None = None,
    target_asn: str = "",
    target_cidr: str = "",
    checkpointer: Any | None = None,
    scope_domains: list[str] | None = None,
    scope_cidrs: list[str] | None = None,
    scope_all: bool = False,
) -> dict[str, Any]:
    """Instantiate and run a single standalone agent against ``target``.

    Returns a dict with status, the deliverable path, and run metadata.
    """
    agent_def = get_standalone_agent(agent_name)

    # Ensure workspace + deliverables directories exist.
    deliverables_path = standalone_deliverables_dir(workspace)
    deliverables_path.mkdir(parents=True, exist_ok=True)

    workflow_id = workflow_id or f"{agent_name}-{int(time.time())}"
    session_metadata = SessionMetadata(id=workflow_id, web_url=target, repo_path=workspace)

    agent = await create_standalone_agent(
        agent_name,
        target,
        workspace,
        session_metadata=session_metadata,
        workflow_id=workflow_id,
        model_override=model_override,
        checkpointer=checkpointer,
        target_asn=target_asn,
        target_cidr=target_cidr,
        scope_domains=scope_domains,
        scope_cidrs=scope_cidrs,
        scope_all=scope_all,
    )

    start = time.time()
    message = f"Run the {agent_def.display_name} against the target: {target}"
    error: str | None = None
    needs_approval = False
    num_messages = 0
    try:
        result = await agent.ainvoke({"messages": [{"role": "user", "content": message}]})
        if isinstance(result, dict):
            num_messages = len(result.get("messages", []))
            # A paused (interrupted) graph never reaches its deliverable write —
            # report that explicitly instead of letting the missing-file check
            # below silently report this as a generic "failed" run.
            needs_approval = bool(result.get("__interrupt__"))
    except Exception as exc:  # surface failure rather than crash the CLI
        error = str(exc)

    deliverable_file = deliverables_path / agent_def.deliverable_filename
    produced = deliverable_file.exists() and deliverable_file.stat().st_size > 0
    if needs_approval:
        status = "needs_approval"
    else:
        status = "completed" if (produced and not error) else "failed"

    # Emit a Finding Packet (P6 handover) derived from the engagement graph so
    # the next agent can pick up context without re-running tools. Best-effort.
    packet_path: str | None = None
    try:
        from ada.src.services.git_manager import deliverables_dir as _graph_dir
        from ada.src.services.knowledge_graph import AttackGraph
        from ada.src.types.finding_packet import build_packet_from_graph, write_packet

        graph_dir = str(_graph_dir(workspace))
        graph = AttackGraph.load_from_workspace(graph_dir)
        packet = build_packet_from_graph(
            agent=agent_name,
            session_id=workflow_id,
            graph=graph,
            phase=agent_def.display_name,
            transport="TOR" if getattr(agent_def, "requires_tor", False) else "CLEARNET",
        )
        packet_path = str(write_packet(graph_dir, packet))
    except Exception:  # never fail a run because the handover write failed
        packet_path = None

    return {
        "agent": agent_name,
        "status": status,
        "target": target,
        "workspace": workspace,
        "deliverable": str(deliverable_file),
        "deliverable_produced": produced,
        "finding_packet": packet_path,
        "duration_ms": int((time.time() - start) * 1000),
        "messages": num_messages,
        "error": error,
    }


async def stream_standalone_agent(
    agent: Any,
    agent_name: str,
    target: str,
    *,
    thread_id: str,
) -> AsyncIterator[dict]:
    """Drive one standalone-agent run, yielding UI events (incl. ``approval_required``).

    Counterpart to :func:`run_standalone_agent` for callers that want a live
    event stream (e.g. the TUI's ``/agent`` slash command) instead of a single
    blocking result. ``agent`` must come from :func:`create_standalone_agent`.
    """
    agent_def = get_standalone_agent(agent_name)
    message = f"Run the {agent_def.display_name} against the target: {target}"
    config = {"configurable": {"thread_id": thread_id}}
    inp = {"messages": [{"role": "user", "content": message}]}

    async for ev in astream_agent_turn(agent, inp, config=config):
        yield ev


async def resume_standalone_agent(
    agent: Any,
    thread_id: str,
    decisions: list[dict],
) -> AsyncIterator[dict]:
    """Resume a standalone-agent run that paused on an ``approval_required`` event."""
    config = {"configurable": {"thread_id": thread_id}}
    command = build_resume_command(decisions)

    async for ev in astream_agent_turn(agent, command, config=config):
        yield ev
