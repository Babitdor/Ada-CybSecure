"""Pipeline state graph — 5-phase penetration testing orchestration.

Replaces apps/worker/src/temporal/workflows.ts with a LangGraph StateGraph.

Phase flow:
  START → pre_recon → recon → vuln_phase → (conditional) exploit_phase → report → END

Checkpointing:
  - Default: InMemorySaver (ephemeral, per-run)
  - Production: PostgresSaver via SHANNON_PG_CONNECTION_STRING env var
    (durable, enables crash recovery and resume)
"""

import logging
import os as _os
import time
from typing import Any, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.store.memory import InMemoryStore

from ada.src.agent import create_agent, create_phase_orchestrator
from ada.src.services.attack_chain import AttackChainGenerator
from ada.src.services.queue_validation import check_exploitation_decision
from ada.src.types.agents import AGENTS, AgentName
from ada.src.types.audit import SessionMetadata
from ada.src.types.config import DistributedConfig
from ada.src.types.metrics import AgentMetrics

logger = logging.getLogger(__name__)


# ── Checkpointer Factory ──────────────────────────────────────────────
# PostgresSaver is optional — falls back to InMemorySaver when
# no SHANNON_PG_CONNECTION_STRING env var is set.

def create_checkpointer() -> Any:
    """Create a checkpointer based on environment configuration.

    When SHANNON_PG_CONNECTION_STRING is set, returns a PostgresSaver
    that connects to the specified PostgreSQL database. Otherwise returns
    an InMemorySaver for ephemeral per-run state.

    The PostgresSaver is used as a context manager — callers must
    enter/exit or use 'with' to manage the connection lifecycle.
    """
    conn_string = _os.environ.get("SHANNON_PG_CONNECTION_STRING")
    if not conn_string:
        return InMemorySaver()

    try:
        from langgraph.checkpoint.postgres import PostgresSaver
        from psycopg import Connection
        from psycopg.rows import dict_row

        conn = Connection.connect(
            conn_string,
            autocommit=True,
            prepare_threshold=0,
            row_factory=dict_row,
        )
        saver = PostgresSaver(conn)
        # Ensure tables exist
        try:
            saver.setup()
        except Exception:
            pass  # setup() may fail if tables already exist — that's OK
        return saver
    except ImportError:
        _os.environ.get("SHANNON_PG_CONNECTION_STRING")  # suppress unused warning
        import warnings as _w
        _w.warn(
            "SHANNON_PG_CONNECTION_STRING set but PostgresSaver not installed. "
            "Install: pip install langgraph-checkpoint-postgres psycopg-binary",
            RuntimeWarning,
            stacklevel=2,
        )
        return InMemorySaver()
    except Exception:
        import warnings as _w
        _w.warn(
            "Failed to connect to PostgreSQL with SHANNON_PG_CONNECTION_STRING. "
            "Falling back to InMemorySaver.",
            RuntimeWarning,
            stacklevel=2,
        )
        return InMemorySaver()

_VULN_AGENT_NAMES = ["injection-vuln", "xss-vuln", "auth-vuln", "ssrf-vuln", "authz-vuln"]
_EXPLOIT_AGENT_NAMES = ["injection-exploit", "xss-exploit", "auth-exploit", "ssrf-exploit", "authz-exploit"]


class PipelineState(TypedDict, total=False):
    """State passed between pipeline phases."""
    web_url: str
    repo_path: str
    deliverables_path: str
    config_path: str | None
    config_data: DistributedConfig | None
    pipeline_testing_mode: bool
    api_key: str | None
    prompt_dir: str | None
    session_metadata: SessionMetadata | None
    workflow_id: str | None
    model_override: str | None

    # Runtime state
    status: str  # "running" | "completed" | "interrupted" | "failed"
    current_phase: str | None
    current_agent: str | None
    completed_agents: list[str]
    failed_agent: str | None
    error: str | None
    start_time: float
    agent_metrics: dict[str, AgentMetrics]
    final_report: str | None

    # HITL interrupt state
    interrupted: bool
    interrupt_request: dict[str, Any] | None  # the pending HITLRequest, if interrupted

    # Attack chain (generated during exploit phase)
    attack_chain: dict | None  # serialised AttackChain.to_dict()


def _record_agent(
    state: PipelineState,
    agent_name: str,
    success: bool,
    metrics: AgentMetrics | None = None,
) -> PipelineState:
    completed = list(state.get("completed_agents", []))
    completed.append(agent_name)
    agent_metrics = dict(state.get("agent_metrics", {}))
    if metrics:
        agent_metrics[agent_name] = metrics
    update: dict[str, Any] = {
        "completed_agents": completed,
        "agent_metrics": agent_metrics,
        "current_agent": None,
    }
    if not success:
        update["failed_agent"] = agent_name
    return {**state, **update}


def build_pipeline_graph(
    checkpointer: Any = None,
) -> StateGraph:
    """Build the 5-phase penetration testing state graph.

    Returns a compiled LangGraph StateGraph ready for .ainvoke().
    All node functions capture checkpointer via closure.
    """

    # Create an InMemoryStore for cross-agent persistent memory.
    # Agents can write findings to /memories/ and read them back
    # across phases and threads.
    _store = InMemoryStore()

    async def _run_agent(state: PipelineState, agent_name: AgentName) -> PipelineState:
        web_url = state.get("web_url", "")
        repo_path = state.get("repo_path", "")
        deliverables_path = state.get("deliverables_path", "")
        session_metadata = state.get("session_metadata")
        workflow_id = state.get("workflow_id")
        config_data = state.get("config_data")
        pipeline_testing_mode = state.get("pipeline_testing_mode", False)
        prompt_dir = state.get("prompt_dir")
        api_key = state.get("api_key")
        model_override = state.get("model_override")

        start_ms = time.time()
        state["current_agent"] = agent_name

        try:
            agent = await create_agent(
                agent_name=agent_name,
                web_url=web_url,
                repo_path=repo_path,
                deliverables_path=deliverables_path,
                session_metadata=session_metadata,
                workflow_id=workflow_id,
                config=config_data,
                pipeline_testing_mode=pipeline_testing_mode,
                prompt_dir=prompt_dir,
                api_key=api_key,
                model_override=model_override,
                checkpointer=checkpointer,
                store=_store,
            )

            result = await agent.ainvoke({
                "messages": [{"role": "user", "content": f"Run {AGENTS[agent_name].display_name} analysis on {web_url}"}]
            })

            duration_ms = int((time.time() - start_ms) * 1000)
            metrics = AgentMetrics(
                duration_ms=duration_ms,
                cost_usd=0.0,
                num_turns=len(result.get("messages", [])) if isinstance(result, dict) else 0,
            )
            return _record_agent(state, agent_name, True, metrics)

        except Exception as e:
            duration_ms = int((time.time() - start_ms) * 1000)
            metrics = AgentMetrics(duration_ms=duration_ms, cost_usd=0.0)
            return {
                **state,
                "failed_agent": agent_name,
                "error": str(e),
                "current_agent": None,
                "agent_metrics": {**state.get("agent_metrics", {}), agent_name: metrics},
                "completed_agents": list(state.get("completed_agents", [])),
            }

    # ── Phase node functions ──────────────────────────────────────────

    async def pre_recon(state: PipelineState) -> PipelineState:
        state["current_phase"] = "pre-recon"
        return await _run_agent(state, "pre-recon")

    async def recon(state: PipelineState) -> PipelineState:
        state["current_phase"] = "recon"
        return await _run_agent(state, "recon")

    async def vuln_phase(state: PipelineState) -> PipelineState:
        state["current_phase"] = "vulnerability-analysis"
        orchestrator = await create_phase_orchestrator(
            phase="vulnerability-analysis",
            web_url=state.get("web_url", ""),
            repo_path=state.get("repo_path", ""),
            deliverables_path=state.get("deliverables_path", ""),
            session_metadata=state.get("session_metadata"),
            workflow_id=state.get("workflow_id"),
            config=state.get("config_data"),
            pipeline_testing_mode=state.get("pipeline_testing_mode", False),
            prompt_dir=state.get("prompt_dir"),
            api_key=state.get("api_key"),
            model_override=state.get("model_override"),
            checkpointer=checkpointer,
            store=_store,
        )
        try:
            await orchestrator.ainvoke({
                "messages": [{"role": "user", "content": f"Run vulnerability analysis on {state.get('web_url', '')}"}]
            })
            # Record all 5 vuln agents as completed
            completed = list(state.get("completed_agents", []))
            for name in _VULN_AGENT_NAMES:
                if name not in completed:
                    completed.append(name)
            return {**state, "completed_agents": completed, "current_phase": "vulnerability-analysis"}
        except Exception as e:
            return {**state, "error": f"Vulnerability analysis failed: {e}", "current_phase": "vulnerability-analysis"}

    async def should_exploit(state: PipelineState) -> str:
        repo_path = state.get("repo_path", "")
        for vt in ["injection", "xss", "auth", "ssrf", "authz"]:
            try:
                decision = await check_exploitation_decision(vt, repo_path)
                if decision.get("should_exploit"):
                    return "exploit_phase"
            except Exception:
                continue
        return "report_phase"

    async def exploit_phase(state: PipelineState) -> PipelineState:
        state["current_phase"] = "exploitation"

        # Generate attack chain for context.
        try:
            web_url = state.get("web_url", "")
            if web_url:
                generator = AttackChainGenerator()
                chain = generator.generate_chain(web_url, objective="comprehensive")
                state["attack_chain"] = chain.to_dict()
                logger.info(
                    "Generated attack chain: %d steps, %.0f%% success probability, ~%ds estimated",
                    chain.hops,
                    chain.success_probability * 100,
                    chain.estimated_time,
                )
        except Exception as exc:
            logger.debug("Attack chain generation failed: %s", exc)

        # Exploit operations require HITL approval
        interrupt_on: dict[str, bool] = {
            "write_file": True,
            "edit_file": True,
            "execute": True,
        }

        orchestrator = await create_phase_orchestrator(
            phase="exploitation",
            web_url=state.get("web_url", ""),
            repo_path=state.get("repo_path", ""),
            deliverables_path=state.get("deliverables_path", ""),
            session_metadata=state.get("session_metadata"),
            workflow_id=state.get("workflow_id"),
            config=state.get("config_data"),
            pipeline_testing_mode=state.get("pipeline_testing_mode", False),
            prompt_dir=state.get("prompt_dir"),
            api_key=state.get("api_key"),
            model_override=state.get("model_override"),
            checkpointer=checkpointer,
            store=_store,
            interrupt_on=interrupt_on,
        )
        try:
            result = await orchestrator.ainvoke({
                "messages": [{"role": "user", "content": f"Run exploitation on {state.get('web_url', '')}"}]
            })
            completed = list(state.get("completed_agents", []))

            # Check for pending interrupts. ainvoke() on a paused graph returns
            # {**latest_state, "__interrupt__": [Interrupt(value=HITLRequest, ...), ...]}
            # — not "next"/"__next__" (those are StateSnapshot attributes from
            # aget_state(), never keys in an ainvoke() result dict).
            interrupts = result.get("__interrupt__") if isinstance(result, dict) else None

            if interrupts:
                state["interrupted"] = True
                state["interrupt_request"] = interrupts[0].value
                state["status"] = "interrupted"
                return {**state, "current_phase": "exploitation"}

            for name in _EXPLOIT_AGENT_NAMES:
                if name not in completed:
                    completed.append(name)
            return {**state, "completed_agents": completed, "current_phase": "exploitation"}
        except Exception as e:
            return {**state, "error": f"Exploitation phase failed: {e}", "current_phase": "exploitation"}

    async def report_phase(state: PipelineState) -> PipelineState:
        state["current_phase"] = "reporting"
        result_state = await _run_agent(state, "report")
        try:
            from ada.src.services.reporting import assemble_final_report
            report = await assemble_final_report(state.get("repo_path", ""), logger=None)
            result_state["final_report"] = report
        except Exception as e:
            result_state["error"] = f"Report assembly failed: {e}"
        result_state["status"] = "completed"
        return result_state

    # ── Build the graph ───────────────────────────────────────────────

    graph = StateGraph(PipelineState)
    graph.add_node("pre_recon", pre_recon)
    graph.add_node("recon", recon)
    graph.add_node("vuln_phase", vuln_phase)
    graph.add_node("exploit_phase", exploit_phase)
    graph.add_node("report_phase", report_phase)

    graph.add_edge(START, "pre_recon")
    graph.add_edge("pre_recon", "recon")
    graph.add_edge("recon", "vuln_phase")

    graph.add_conditional_edges(
        "vuln_phase",
        should_exploit,
        {"exploit_phase": "exploit_phase", "report_phase": "report_phase"},
    )

    graph.add_edge("exploit_phase", "report_phase")
    graph.add_edge("report_phase", END)

    compiled = graph.compile(checkpointer=checkpointer or create_checkpointer())
    return compiled


async def run_pipeline(
    web_url: str,
    repo_path: str,
    deliverables_path: str | None = None,
    session_metadata: SessionMetadata | None = None,
    workflow_id: str | None = None,
    config_data: DistributedConfig | None = None,
    pipeline_testing_mode: bool = False,
    prompt_dir: str | None = None,
    api_key: str | None = None,
    model_override: str | None = None,
    stream: bool = False,
    thread_id: str | None = None,
    checkpointer_param: Any | None = None,
) -> dict[str, Any]:
    """Run the full pentest pipeline.

    Args:
        web_url: Target web application URL
        repo_path: Absolute path to the cloned repository
        deliverables_path: Path for deliverables (default: repo_path/.shannon/deliverables)
        session_metadata: Session metadata for audit tracking
        workflow_id: Unique workflow identifier
        config_data: Parsed configuration
        pipeline_testing_mode: Use faster retry config
        prompt_dir: Override prompt template directory
        api_key: API key for LLM provider
        model_override: Override the model to use
        stream: If True, use streaming (returns async generator)
        thread_id: Thread ID for checkpointer

    Returns:
        Final PipelineState dict (or async generator if stream=True)
    """
    if deliverables_path is None:
        from ada.src.services.git_manager import deliverables_dir
        deliverables_path = deliverables_dir(repo_path)

    if session_metadata is None:
        session_metadata = SessionMetadata(
            id=workflow_id or f"pipeline-{int(time.time())}",
            web_url=web_url,
            repo_path=repo_path,
        )

    if thread_id is None:
        thread_id = session_metadata.id

    checkpointer = checkpointer_param or create_checkpointer()
    graph = build_pipeline_graph(checkpointer=checkpointer)

    initial_state: PipelineState = {
        "web_url": web_url,
        "repo_path": repo_path,
        "deliverables_path": deliverables_path,
        "session_metadata": session_metadata,
        "workflow_id": workflow_id,
        "config_data": config_data,
        "pipeline_testing_mode": pipeline_testing_mode,
        "prompt_dir": prompt_dir,
        "api_key": api_key,
        "model_override": model_override,
        "status": "running",
        "current_phase": None,
        "current_agent": None,
        "completed_agents": [],
        "failed_agent": None,
        "error": None,
        "start_time": time.time(),
        "agent_metrics": {},
        "final_report": None,
        "interrupted": False,
        "interrupt_request": None,
        "attack_chain": None,
    }

    config = {"configurable": {"thread_id": thread_id}}

    if stream:
        return graph.astream(initial_state, config)

    return await graph.ainvoke(initial_state, config)


async def resume_pipeline(
    thread_id: str,
    decision: str = "approved",
    edited_args: dict[str, Any] | None = None,
    checkpointer_param: Any | None = None,
) -> dict[str, Any]:
    """Resume a pipeline that was interrupted by HITL.

    After an exploit-phase interrupt (e.g., before write_file, execute),
    call this to approve, reject, or edit the pending tool call and
    continue execution to the report phase.

    Args:
        thread_id: Thread ID used when the pipeline was started.
        decision: "approved" | "rejected" | "edit"
        edited_args: If decision="edit", the modified tool arguments.
        checkpointer_param: The same checkpointer used for run_pipeline.

    Returns:
        Final PipelineState dict after resumption.
    """
    from langgraph.types import Command

    checkpointer = checkpointer_param or create_checkpointer()
    graph = build_pipeline_graph(checkpointer=checkpointer)
    config = {"configurable": {"thread_id": thread_id}}

    state = await graph.aget_state(config)
    if not state.next:
        # No pending interrupts — nothing to resume
        return state.values

    # HumanInTheLoopMiddleware expects {"decisions": [Decision, ...]}, one per
    # pending action request, in order — not an {"approved": True}-shaped value.
    request = state.values.get("interrupt_request") or {}
    n = len(request.get("action_requests") or [None])
    if decision == "rejected":
        decisions: list[dict[str, Any]] = [{"type": "reject"} for _ in range(n)]
    elif decision == "edit" and edited_args:
        decisions = [{"type": "edit", "edited_action": edited_args} for _ in range(n)]
    else:
        decisions = [{"type": "approve"} for _ in range(n)]

    result = await graph.ainvoke(Command(resume={"decisions": decisions}), config)

    return result if isinstance(result, dict) else result[0] if isinstance(result, list) else {}
