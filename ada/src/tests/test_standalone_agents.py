"""Tests for the standalone PRD_1 specialist agents.

Runs offline (no API key / no network):
- registry ↔ prompt-file completeness
- every prompt loads with no unresolved {{vars}} or missing includes
- the factory builds a compiled agent with the expected tools (fake model)
- the CLI `agent --list` lists all agents

Run with:  python -m ada.src.tests.test_standalone_agents
"""

import asyncio
import contextlib
import io
import sys
from pathlib import Path

_PROMPTS_AGENTS_DIR = Path(__file__).resolve().parent.parent / "prompts" / "agents"


async def test_registry_matches_prompt_files():
    from ada.src.types.standalone_agents import STANDALONE_AGENTS

    # Prompts in agents/ that are NOT standalone agents (e.g. operator is used by the TUI)
    _NON_STANDALONE = {"operator"}
    prompt_files = {p.stem for p in _PROMPTS_AGENTS_DIR.glob("*.txt") if p.stem not in _NON_STANDALONE}
    registry_names = set(STANDALONE_AGENTS.keys())

    missing_in_registry = prompt_files - registry_names
    missing_prompt_file = registry_names - prompt_files
    assert not missing_in_registry, f"Prompts with no registry entry: {missing_in_registry}"
    assert not missing_prompt_file, f"Registry entries with no prompt file: {missing_prompt_file}"
    assert len(STANDALONE_AGENTS) == 15, f"Expected 15 agents, got {len(STANDALONE_AGENTS)}"
    print(f"  ✅ Registry matches {len(prompt_files)} prompt files")


async def test_prompts_load_clean():
    import re

    from ada.src.services.prompt_manager import load_prompt
    from ada.src.types.standalone_agents import STANDALONE_AGENTS

    for name, defn in STANDALONE_AGENTS.items():
        text = await load_prompt(
            defn.prompt_template,
            variables={
                "web_url": "example.com",
                "repo_path": "/tmp/ws",
                "target_domain": "example.com",
                "target_asn": "AS65535",
                "target_cidr": "203.0.113.0/24",
            },
        )
        unresolved = re.findall(r"\{\{[A-Z_]+\}\}", text)
        assert not unresolved, f"{name}: unresolved template vars {set(unresolved)}"
        assert "include not found" not in text, f"{name}: has a missing @include"
        assert text.strip(), f"{name}: empty prompt"
    print(f"  ✅ All {len(STANDALONE_AGENTS)} prompts load with no unresolved vars/includes")


async def test_build_tools():
    from ada.src.tools.agent_tools import build_tools

    tools = build_tools(
        ["run_security_tool", "cve_lookup", "mitre_lookup", "query_attack_graph"],
        "/tmp/ws",
    )
    names = {t.name for t in tools}
    assert names == {"run_security_tool", "cve_lookup", "mitre_lookup", "query_attack_graph"}, names

    # Unknown tools are skipped, not fatal.
    partial = build_tools(["cve_lookup", "does_not_exist"], "/tmp/ws")
    assert {t.name for t in partial} == {"cve_lookup"}
    print("  ✅ Tool layer resolves known tools and skips unknown ones")


async def test_run_security_tool_unknown_tool():
    from ada.src.tools.agent_tools import build_tools

    (tool,) = build_tools(["run_security_tool"], ".")
    # An unregistered tool name is rejected before any execution.
    out = await tool.ainvoke({"tool": "rm", "target": "example.com"})
    assert "Unknown tool" in out, out
    print("  ✅ run_security_tool rejects unknown tools")


async def test_factory_builds_agent():
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage

    from ada.src.standalone import create_standalone_agent

    fake = GenericFakeChatModel(messages=iter([AIMessage(content="done")]))
    agent = await create_standalone_agent(
        "reconnaissance",
        "example.com",
        "/tmp/ws-recon",
        model_override=fake,
    )
    assert agent is not None
    assert hasattr(agent, "ainvoke")
    print("  ✅ Factory builds a compiled agent with a fake model")


async def test_cli_list():
    from ada.src.main import run_agent_async
    from ada.src.types.standalone_agents import list_standalone_agents

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = await run_agent_async(["--list"])
    output = buf.getvalue()
    assert rc == 0
    for name in list_standalone_agents():
        assert name in output, f"{name} missing from --list output"
    print("  ✅ CLI `agent --list` lists all agents")


async def main() -> int:
    tests = [
        ("Registry completeness", test_registry_matches_prompt_files),
        ("Prompts load clean", test_prompts_load_clean),
        ("Tool layer", test_build_tools),
        ("Tool unknown-tool guard", test_run_security_tool_unknown_tool),
        ("Factory builds agent", test_factory_builds_agent),
        ("CLI list", test_cli_list),
    ]

    print(f"\n{'='*50}")
    print("  Standalone Agents — Tests")
    print(f"{'='*50}\n")

    passed = failed = 0
    for label, fn in tests:
        try:
            await fn()
            passed += 1
        except Exception as e:
            print(f"  ✗ {label}: {e}")
            import traceback
            traceback.print_exc()
            failed += 1

    print(f"\n{'='*50}")
    print(f"  Results: {passed} passed, {failed} failed")
    print(f"{'='*50}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(asyncio.run(main()))
