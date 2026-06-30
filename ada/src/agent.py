"""Agent factory — creates Deep Agents for Shannon's pentest pipeline.

Uses create_deep_agent() with:
- Per-agent system prompts (loaded from prompt templates)
- Middleware for git, audit, validation, billing
- CompositeBackend for filesystem access
- Checkpointer for durability
- Subagents for parallel specialized analysis
"""

from deepagents import CompiledSubAgent, create_deep_agent

from ada.src.backends import create_shannon_backend
from ada.src.middleware import AuditMiddleware, BillingMiddleware, GitMiddleware, ValidationMiddleware
from ada.src.services.prompt_manager import load_prompt
from ada.src.types.agents import AGENTS, AgentName, PhaseName
from ada.src.types.audit import SessionMetadata
from ada.src.types.config import DistributedConfig


async def create_agent(
    agent_name: AgentName,
    web_url: str,
    repo_path: str,
    deliverables_path: str,
    session_metadata: SessionMetadata,
    workflow_id: str | None = None,
    config: DistributedConfig | None = None,
    pipeline_testing_mode: bool = False,
    prompt_dir: str | None = None,
    api_key: str | None = None,
    model_override: str | None = None,
    attempt_number: int = 1,
    checkpointer=None,
    store=None,
) -> object:
    """Create a Deep Agent configured for a Shannon pipeline agent.

    Returns a compiled LangGraph agent ready for .ainvoke() or .astream().
    """
    agent_def = AGENTS[agent_name]

    # Load prompt template
    prompt = await load_prompt(
        agent_def.prompt_template,
        variables={
            "web_url": web_url,
            "repo_path": repo_path,
            "PLAYWRIGHT_SESSION": _get_playwright_session(agent_name),
        },
        config=config,
        pipeline_testing_mode=pipeline_testing_mode,
        prompt_dir=prompt_dir,
    )

    # Build middleware
    git = GitMiddleware(repo_path, deliverables_path, agent_name)
    git.set_attempt_number(attempt_number)

    audit = AuditMiddleware(agent_name, session_metadata, workflow_id)
    audit.set_attempt_number(attempt_number)

    validation = ValidationMiddleware(
        agent_name,
        agent_def.deliverable_filename,
        deliverables_path,
    )

    billing = BillingMiddleware()

    # Create backend — pass the CompositeBackend directly
    backend = create_shannon_backend(repo_path=repo_path, store=store)

    # Determine model — normalize ollama: prefix through _build_ollama_model
    if model_override:
        if model_override.startswith("ollama:"):
            model_name = model_override.removeprefix("ollama:")
            model = _build_ollama_model(model_name)
        else:
            model = model_override
    else:
        model = _resolve_model(agent_def.model_tier)

    # Build the agent
    agent = create_deep_agent(
        model=model,
        system_prompt=prompt,
        backend=backend,
        checkpointer=checkpointer,
        store=store,
        middleware=[git, audit, billing, validation],
    )

    return agent


def _get_playwright_session(agent_name: AgentName) -> str:
    """Get the Playwright session for an agent."""
    try:
        from ada.src.types.agents import PLAYWRIGHT_SESSION_MAPPING
        template_name = AGENTS[agent_name].prompt_template
        return PLAYWRIGHT_SESSION_MAPPING.get(template_name, "agent1")
    except (ImportError, AttributeError, KeyError):
        return "agent1"


def _resolve_model(model_tier: str | None) -> str | object:
    """Resolve model tier to a model string or ChatModel instance.

    Supports:
      - anthropic:claude-*  → string for init_chat_model (default)
      - ollama:model_name   → ChatOllama instance with configurable base URL

    Environment variables:
      ANTHROPIC_MODEL       Override the Anthropic model name
      SHANNON_LLM_BASE_URL  Base URL for Ollama API (default: http://localhost:11434)
      SHANNON_LLM_API_KEY   Optional API key for cloud Ollama endpoints
    """
    import os as _os

    # Check environment override for model name
    env_override = _os.environ.get("ANTHROPIC_MODEL")
    if env_override:
        if env_override.startswith("ollama:"):
            model_name = env_override.removeprefix("ollama:")
            return _build_ollama_model(model_name)
        return f"anthropic:{env_override}"

    # Check if Ollama is the default provider
    provider = _os.environ.get("SHANNON_LLM_PROVIDER")
    if provider == "ollama":
        default_ollama = _os.environ.get("SHANNON_LLM_MODEL", "deepseek-v4-flash:cloud")
        return _build_ollama_model(default_ollama)

    if model_tier == "large":
        return "anthropic:claude-sonnet-4-5-20250929"
    elif model_tier == "small":
        return "anthropic:claude-haiku-3-5-20241022"

    return "anthropic:claude-sonnet-4-5-20250929"


def _build_ollama_model(model_name: str) -> object:
    """Build a ChatOllama instance with configurable base URL and API key.

    For Ollama Cloud, set SHANNON_LLM_BASE_URL=https://ollama.com and
    SHANNON_LLM_API_KEY to an ollama.com key. ChatOllama has no api_key
    field, so the key is forwarded to the underlying httpx client as a
    Bearer Authorization header. For a local daemon, leave the key unset.
    """
    import os as _os
    from langchain_ollama import ChatOllama

    base_url = _os.environ.get("SHANNON_LLM_BASE_URL", "http://localhost:11434")
    api_key = _os.environ.get("SHANNON_LLM_API_KEY")

    kwargs: dict = {
        "model": model_name,
        "base_url": base_url,
        "temperature": 0.1,
        "num_predict": 16384,
    }
    if api_key:
        kwargs["client_kwargs"] = {"headers": {"Authorization": f"Bearer {api_key}"}}

    return ChatOllama(**kwargs)


_VULN_AGENT_NAMES = ["injection-vuln", "xss-vuln", "auth-vuln", "ssrf-vuln", "authz-vuln"]
_EXPLOIT_AGENT_NAMES = ["injection-exploit", "xss-exploit", "auth-exploit", "ssrf-exploit", "authz-exploit"]


async def create_phase_orchestrator(
    phase: PhaseName,
    web_url: str,
    repo_path: str,
    deliverables_path: str,
    session_metadata: SessionMetadata,
    workflow_id: str | None = None,
    config: DistributedConfig | None = None,
    pipeline_testing_mode: bool = False,
    prompt_dir: str | None = None,
    api_key: str | None = None,
    model_override: str | None = None,
    checkpointer=None,
    store=None,
    interrupt_on: dict[str, bool] | None = None,
) -> object:
    """Create a Deep Agent orchestrator that dispatches subagents for a phase.

    The orchestrator uses CompiledSubAgent to delegate each agent's work
    as an isolated sub-task, giving each its own middleware, backend, and
    system prompt.  The orchestrator's system prompt instructs it to
    dispatch all subagents and collect their results.

    This replaces manual asyncio.gather() with Deep Agents subagent
    delegation for better isolation, error handling, and observability.

    Args:
        interrupt_on: Tool names to pause execution before for HITL.
                      Used for exploit phase to require human approval
                      before write_file, edit_file, execute, etc.
    """
    agent_names = _VULN_AGENT_NAMES if phase == "vulnerability-analysis" else _EXPLOIT_AGENT_NAMES

    # Build subagent specs
    subagent_specs = []
    for name in agent_names:
        agent_def = AGENTS[name]

        # Load this subagent's prompt
        sub_prompt = await load_prompt(
            agent_def.prompt_template,
            variables={
                "web_url": web_url,
                "repo_path": repo_path,
                "PLAYWRIGHT_SESSION": _get_playwright_session(name),
            },
            config=config,
            pipeline_testing_mode=pipeline_testing_mode,
            prompt_dir=prompt_dir,
        )

        # Build middleware for this subagent
        git = GitMiddleware(repo_path, deliverables_path, name)
        audit = AuditMiddleware(name, session_metadata, workflow_id)
        validation = ValidationMiddleware(name, agent_def.deliverable_filename, deliverables_path)
        billing = BillingMiddleware()

        # Create backend for this subagent
        backend = create_shannon_backend(repo_path=repo_path, store=store)

        # Determine model
        model = model_override or _resolve_model(agent_def.model_tier)

        # Compile each subagent as a standalone Deep Agent
        sub_agent = create_deep_agent(
            model=model,
            system_prompt=sub_prompt,
            backend=backend,
            checkpointer=checkpointer,
            store=store,
            middleware=[git, audit, billing, validation],
        )

        subagent_specs.append(CompiledSubAgent(
            name=name.replace("-", "_"),
            description=agent_def.display_name,
            runnable=sub_agent,
        ))

    # Orchestrator prompt — dispatch all subagents
    phase_label = "vulnerability analysis" if phase == "vulnerability-analysis" else "exploitation"
    orchestrator_prompt = (
        f"You are the {phase_label} orchestrator for a penetration test against {web_url}. "
        f"You are responsible for dispatching all {len(subagent_specs)} specialized analysis subagents. "
        "For each subagent, use the `task` tool to delegate the work. "
        "Collect all results, summarize what each subagent found, and report back.\n\n"
        f"Target: {web_url}\n"
        f"Repository: {repo_path}\n"
        "You can save important findings to /memories/ for persistence across agents.\n"
    )

    # Determine orchestrator model
    orch_model = None
    if model_override:
        if model_override.startswith("ollama:"):
            model_name = model_override.removeprefix("ollama:")
            orch_model = _build_ollama_model(model_name)
        else:
            orch_model = model_override
    else:
        orch_model = _resolve_model(None)

    orchestrator = create_deep_agent(
        system_prompt=orchestrator_prompt,
        subagents=subagent_specs,
        checkpointer=checkpointer,
        model=orch_model,
        store=store,
        interrupt_on=interrupt_on,
    )

    return orchestrator
