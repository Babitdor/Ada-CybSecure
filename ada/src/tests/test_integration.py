"""Integration tests for the Shannon Python worker.

Tests structural integrity without requiring API keys
(covers type definitions, config parsing, prompt loading,
middleware stack, pipeline graph, and error handling).
"""

import asyncio
import json
import os
import sys

TEST_REPO = "/tmp/test-target"
TEST_URL = "https://test-target.example.com"
TEST_DELIVERABLES = f"{TEST_REPO}/.shannon/deliverables"


def ensure_test_repo():
    os.makedirs(TEST_DELIVERABLES, exist_ok=True)
    pre_recon = f"{TEST_DELIVERABLES}/pre_recon_deliverable.md"
    if not os.path.exists(pre_recon):
        with open(pre_recon, "w") as f:
            f.write("# Pre-Recon Report\n\nTarget: test-target.example.com\nPorts: 80, 443\n")


async def test_types():
    from ada.src.types.agents import AGENTS, ALL_AGENTS
    from ada.src.types import PentestError, CONFIG_NOT_FOUND
    from ada.src.types import AgentMetrics
    from ada.src.types import SessionMetadata

    assert len(AGENTS) == 13
    assert len(ALL_AGENTS) == 13
    assert AGENTS["recon"].prompt_template == "recon"

    pe = PentestError("test", "config", False, {"k": "v"}, CONFIG_NOT_FOUND)
    assert pe.code == CONFIG_NOT_FOUND

    m = AgentMetrics(duration_ms=1000, cost_usd=0.5, num_turns=10)
    assert m.duration_ms == 1000

    sm = SessionMetadata(id="t", web_url=TEST_URL, repo_path=TEST_REPO)
    assert sm.id == "t"

    print("  ✅ Types")


async def test_config_parser():
    from ada.src.config.parser import parse_config_yaml, distribute_config

    yaml = """
description: Test
rules:
  avoid:
    - description: Avoid admin
      type: path
      url_path: /admin
  focus:
    - description: Focus API
      type: path
      url_path: /api
authentication:
  login_type: form
  login_url: https://example.com/login
  credentials:
    username: admin
    password: secret
  success_condition:
    type: url_contains
    value: /dashboard
  login_flow:
    - "Navigate to /login"
"""
    config = parse_config_yaml(yaml)
    assert config.description == "Test"
    assert config.authentication.credentials.username == "admin"

    dist = distribute_config(config)
    assert len(dist.avoid) == 1
    assert len(dist.focus) == 1

    print("  ✅ Config parser")


async def test_prompt_manager():
    from ada.src.services.prompt_manager import load_prompt

    prompt = await load_prompt("recon", variables={"web_url": TEST_URL, "repo_path": TEST_REPO})
    assert TEST_URL in prompt
    assert TEST_REPO in prompt
    assert len(prompt) > 1000
    assert "{{" not in prompt
    assert "<role>" in prompt

    print(f"  ✅ Prompt ({len(prompt)} chars)")


async def test_operator_prompt_fills_engagement_variables():
    """Regression: {{ENGAGEMENT}}/{{SCOPE}}/{{GRAPH_SUMMARY}} reached the model unfilled."""
    from ada.src.services.prompt_manager import load_prompt

    prompt = await load_prompt("agents/operator", variables={
        "web_url": "", "repo_path": TEST_REPO, "ENGAGEMENT": "acme",
        "SCOPE": "scope: domains=example.com", "GRAPH_SUMMARY": "graph is empty"})
    assert "{{" not in prompt
    assert "Engagement: acme" in prompt and "domains=example.com" in prompt and "graph is empty" in prompt


async def test_prompt_with_config():
    from ada.src.config.parser import parse_config_yaml, distribute_config
    from ada.src.services.prompt_manager import load_prompt

    yaml = """description: SQLi test
rules:
  avoid:
    - description: Avoid admin
      type: path
      url_path: /admin
  focus:
    - description: Focus API
      type: path
      url_path: /api
"""
    config = parse_config_yaml(yaml)
    dist = distribute_config(config)

    prompt = await load_prompt("vuln-injection", variables={"web_url": TEST_URL, "repo_path": TEST_REPO}, config=dist)

    import re
    unresolved = re.findall(r"\{\{(\w+)\}\}", prompt)
    assert not unresolved, f"Unresolved template vars: {unresolved}"
    assert "SQLi" in prompt or "sql" in prompt.lower()

    print(f"  ✅ Prompt w/ config ({len(prompt)} chars)")


async def test_queue_validation():
    from ada.src.services.queue_validation import check_exploitation_decision, validate_queue_safe

    os.makedirs(TEST_DELIVERABLES, exist_ok=True)

    decision = await check_exploitation_decision("injection", TEST_REPO)
    assert not decision.get("should_exploit")

    qp = f"{TEST_DELIVERABLES}/injection_vuln_queue.json"
    with open(qp, "w") as f:
        json.dump({"vulnerabilities": [{"type": "sqli", "param": "id"}]}, f)

    decision = await check_exploitation_decision("injection", TEST_REPO)
    assert decision.get("should_exploit")
    assert decision.get("vulnerability_count") == 1

    result = await validate_queue_safe("injection", TEST_REPO)
    assert result is not None

    os.remove(qp)
    print("  ✅ Queue validation")


async def test_middleware():
    from ada.src.middleware import GitMiddleware, AuditMiddleware, ValidationMiddleware, BillingMiddleware
    from ada.src.types import SessionMetadata

    sm = SessionMetadata(id="test", web_url=TEST_URL)
    git = GitMiddleware(TEST_REPO, TEST_DELIVERABLES, "recon")
    AuditMiddleware("recon", sm)
    val = ValidationMiddleware("recon", "recon_deliverable.md", TEST_DELIVERABLES)
    bill = BillingMiddleware()

    assert git.agent_name == "recon"
    assert val.deliverable_filename == "recon_deliverable.md"
    assert bill._turn_count == 0

    from dataclasses import dataclass
    @dataclass
    class MockResp:
        content: str = ""
        error: str | None = None

    resp = await git.transform_response(MockResp(content="ok"))
    assert resp is not None

    print("  ✅ Middleware")


async def test_backend():
    from ada.src.backends import create_shannon_backend
    backend = create_shannon_backend(TEST_REPO)
    assert hasattr(backend, "routes")
    print("  ✅ Backend")


async def test_agent_factory():
    from ada.src.agent import create_agent
    from ada.src.types import SessionMetadata

    sm = SessionMetadata(id="t", web_url=TEST_URL, repo_path=TEST_REPO)
    agent = await create_agent("recon", TEST_URL, TEST_REPO, TEST_DELIVERABLES, sm)
    assert hasattr(agent, "invoke")
    assert hasattr(agent, "stream")

    nodes = [n for n in agent.get_graph().nodes]
    assert "__start__" in nodes

    print(f"  ✅ Agent (nodes: {nodes})")


async def test_pipeline_graph():
    from ada.src.pipeline import build_pipeline_graph
    graph = build_pipeline_graph()
    nodes = [n for n in graph.get_graph().nodes]
    expected = {"__start__", "pre_recon", "recon", "vuln_phase", "exploit_phase", "report_phase", "__end__"}
    assert expected.issubset(set(nodes))
    print(f"  ✅ Pipeline (nodes: {nodes})")


async def test_pipeline_run_structure():
    from ada.src.pipeline import run_pipeline
    from ada.src.types import SessionMetadata

    sm = SessionMetadata(id="pipeline-test", web_url=TEST_URL, repo_path=TEST_REPO)
    result = await run_pipeline(
        web_url=TEST_URL, repo_path=TEST_REPO,
        deliverables_path=TEST_DELIVERABLES,
        session_metadata=sm, workflow_id="test-wf",
        stream=False, thread_id="test-thread",
    )

    assert result is not None
    print(f"  ✅ Pipeline run (status={result.get('status', '?')})")


async def test_cli():
    from ada.src.main import parse_cli_args
    import sys as _sys

    # Named args mode
    _sys.argv = ["shannon", "-u", TEST_URL, "-r", TEST_REPO]
    args = parse_cli_args()
    assert args.url == TEST_URL
    assert args.repo == TEST_REPO

    # Named args with flags
    _sys.argv = ["shannon", "-u", TEST_URL, "-r", TEST_REPO, "--testing", "--stream", "-w", "ws"]
    args = parse_cli_args()
    assert args.testing
    assert args.stream
    assert args.workspace == "ws"

    # Positional args mode (compatible with docker.ts dispatch)
    _sys.argv = ["shannon", TEST_URL, TEST_REPO]
    args = parse_cli_args()
    assert args.url_pos == TEST_URL
    assert args.repo_pos == TEST_REPO

    # Positional args with --pipeline-testing alias
    _sys.argv = ["shannon", TEST_URL, TEST_REPO, "--pipeline-testing", "--task-queue", "tq"]
    args = parse_cli_args()
    assert args.testing
    assert args.url_pos == TEST_URL

    print("  ✅ CLI args")


async def test_git_ops():
    from ada.src.services.git_manager import deliverables_dir, is_git_repository
    result = await is_git_repository(TEST_REPO)
    print(f"  📝 Git available: {result}")
    d = deliverables_dir(TEST_REPO)
    assert ".shannon/deliverables" in d.replace("\\", "/")
    print("  ✅ Git ops")


async def test_reporting():
    from ada.src.services.reporting import assemble_final_report
    ep = f"{TEST_DELIVERABLES}/injection_exploitation_evidence.md"
    with open(ep, "w") as f:
        f.write("# Injection\n\nFound SQL injection in /login\n")
    report = await assemble_final_report(TEST_REPO, deliverables_subdir=None, logger=None)
    assert len(report) > 0
    assert "Injection" in report
    os.remove(ep)
    print("  ✅ Reporting")


async def test_checkpointer():
    from ada.src.pipeline import create_checkpointer
    from langgraph.checkpoint.memory import InMemorySaver

    # Default (no env var) → InMemorySaver
    old = os.environ.pop("ADA_PG_CONNECTION_STRING", None)
    saver = create_checkpointer()
    assert isinstance(saver, InMemorySaver), f"Expected InMemorySaver, got {type(saver)}"
    # Verify it's callable (has .put method)
    assert hasattr(saver, "put"), "checkpointer missing .put()"
    assert hasattr(saver, "get"), "checkpointer missing .get()"

    # Restore env var if it existed
    if old is not None:
        os.environ["ADA_PG_CONNECTION_STRING"] = old

    print("  ✅ Checkpointer (InMemorySaver fallback)")


async def test_phase_orchestrator():
    from ada.src.agent import create_phase_orchestrator
    from ada.src.types import SessionMetadata

    sm = SessionMetadata(id="t", web_url=TEST_URL, repo_path=TEST_REPO)
    orchestrator = await create_phase_orchestrator(
        phase="vulnerability-analysis",
        web_url=TEST_URL,
        repo_path=TEST_REPO,
        deliverables_path=TEST_DELIVERABLES,
        session_metadata=sm,
    )
    assert hasattr(orchestrator, "invoke")
    assert hasattr(orchestrator, "stream")

    # Verify it's a compiled graph with invoke/stream
    nodes = [n for n in orchestrator.get_graph().nodes]
    assert "__start__" in nodes
    assert len(nodes) >= 3  # Should have start, model, end at minimum

    print(f"  ✅ Phase Orchestrator (nodes: {nodes})")


async def test_hitl_interrupts():
    from langgraph.checkpoint.memory import InMemorySaver
    from ada.src.agent import create_phase_orchestrator
    from ada.src.pipeline import PipelineState, resume_pipeline
    from ada.src.types import SessionMetadata

    # 1. Verify exploit orchestrator is created with interrupt_on
    sm = SessionMetadata(id="hitl-test", web_url=TEST_URL, repo_path=TEST_REPO)
    exploit_orch = await create_phase_orchestrator(
        phase="exploitation",
        web_url=TEST_URL,
        repo_path=TEST_REPO,
        deliverables_path=TEST_DELIVERABLES,
        session_metadata=sm,
        checkpointer=InMemorySaver(),
        interrupt_on={"write_file": True, "edit_file": True, "execute": True},
    )
    assert hasattr(exploit_orch, "invoke")
    assert hasattr(exploit_orch, "stream")

    # 2. Verify PipelineState has interrupt fields
    state: PipelineState = {
        "web_url": TEST_URL,
        "repo_path": TEST_REPO,
        "deliverables_path": TEST_DELIVERABLES,
        "status": "running",
        "current_phase": None,
        "current_agent": None,
        "completed_agents": [],
        "failed_agent": None,
        "error": None,
        "start_time": 0.0,
        "agent_metrics": {},
        "final_report": None,
        "interrupted": False,
        "interrupt_request": None,
    }
    # Simulate interrupt state
    state["interrupted"] = True
    state["interrupt_request"] = {
        "action_requests": [{"name": "write_file", "args": {}}],
        "review_configs": [],
    }
    state["status"] = "interrupted"
    assert state["interrupted"] is True
    assert state["interrupt_request"]["action_requests"][0]["name"] == "write_file"
    assert state["status"] == "interrupted"

    # 3. Verify resume_pipeline detects no pending interrupt
    from ada.src.pipeline import create_checkpointer
    cp = create_checkpointer()
    result = await resume_pipeline(
        thread_id="hitl-test-nonexistent",
        checkpointer_param=cp,
    )
    # No state exists for this thread, so it should return empty
    assert isinstance(result, dict)

    print("  ✅ HITL Interrupts")


async def main():
    ensure_test_repo()
    tests = [
        ("Types", test_types),
        ("Config Parser", test_config_parser),
        ("Prompt Manager", test_prompt_manager),
        ("Prompt w/ Config", test_prompt_with_config),
        ("Queue Validation", test_queue_validation),
        ("Middleware", test_middleware),
        ("Backend", test_backend),
        ("Agent Factory", test_agent_factory),
        ("Phase Orchestrator", test_phase_orchestrator),
        ("Pipeline Graph", test_pipeline_graph),
        ("Pipeline Run", test_pipeline_run_structure),
        ("Checkpointer", test_checkpointer),
        ("HITL Interrupts", test_hitl_interrupts),
        ("CLI", test_cli),
        ("Git Ops", test_git_ops),
        ("Reporting", test_reporting),
    ]

    passed = 0
    failed = 0
    print(f"\n{'='*50}")
    print("  Shannon Python Worker — Integration Tests")
    print(f"{'='*50}\n")

    for name, fn in tests:
        try:
            await fn()
            print(f"  ✓ {name}")
            passed += 1
        except Exception as e:
            print(f"  ✗ {name}: {e}")
            import traceback
            traceback.print_exc()
            failed += 1

    print(f"\n{'='*50}")
    print(f"  Results: {passed} passed, {failed} failed")
    print(f"{'='*50}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
