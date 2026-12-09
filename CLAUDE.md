# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Nova-Secure (formerly Ada CybSecure): an autonomous security agent driven from a terminal chat. The user-facing name is Nova-Secure and the command is `nova-secure`. Internals deliberately keep `ada`: the Python package `ada/`, the `ADA_*` env vars, `~/.ada`, the `ada-*` Docker images and the crate directory, so existing `.env` files, engagements and images keep working. The screen is the Rust `nova-secure` binary (`crates/ada-cli`, ratatui). Everything behind it runs in a Python runtime (`ada/`, built on deepagents/LangGraph). Bare `nova-secure` draws the TUI and spawns `python -m ada.src.bridge`; its only subcommands are `setup` and `uninstall`. Every other feature is a slash command, dispatched in `Session.slash` in `ada/src/bridge.py`.

**TUI split.** `ada/src/bridge.py` is a headless controller holding all state and logic. `crates/ada-cli/src/tui.rs` only renders and handles keys. They talk in JSON lines over the child's stdin/stdout, and the full event list is in the `bridge.py` docstring. A new UI feature usually needs both sides: emit an event in `Session`, handle it in `App::apply`. The bridge re-points fd 1 at stderr so stray prints can't corrupt the protocol. Python stderr goes to `~/.ada/tui.log`, so check there when the TUI says the runtime exited.

## Commands

```bash
pip install -e .                                   # editable install of the Python runtime (no console scripts)
cd crates/ada-cli && cargo build --release         # `nova-secure`, the TUI
cd crates/ada-cli && cargo test                    # TUI state/key handling + markdown renderer

python -m pytest ada/src/tests/ -q                 # full suite (pytest asyncio_mode=auto)
python -m pytest ada/src/tests/test_workstation.py::test_name -q   # single test
```

The test suite is offline and deterministic: it makes no network calls, runs no real tools and calls no LLM. Keep it that way. `test_bridge.py` covers the controller, including a real stdio round trip with the bridge process.

`python -m ada.src.main` is an internal, undocumented CLI (`agent`, `tools`, `report`, pipeline `--url/--repo`) for scripting and tests. Users don't see it.

On Windows, set `PYTHONIOENCODING=utf-8` when printing module source or docstrings. They contain non-ASCII characters (→, —).

## Architecture

**Three ways to run agents.** All three build deepagents graphs through `create_agent()` in `ada/src/agent.py`, and all three drive turns through the shared HITL helper in `ada/src/agent_stream.py` (`astream_agent_turn` / `build_resume_command`). Change interrupt or resume behavior there, not in each caller.
- `operator.py`: the conversational orchestrator behind the TUI chat. Its checkpointer is keyed on the engagement, so a "yes" continues a plan the agent proposed earlier.
- `standalone.py`: runs one specialist (`/agent <name> <target>`). Agent definitions live in `types/standalone_agents.py` (`STANDALONE_AGENTS`). System prompts are in `prompts/agents/<name>.txt`.
- `pipeline.py`: the 5-phase LangGraph `StateGraph` (pre_recon → recon → vuln → exploit → report) for `/pipeline`. Its prompts are `prompts/*.txt` plus `prompts/shared/`, and `services/prompt_manager.py` fills in `{{VAR}}` placeholders. The checkpointer is InMemorySaver, or Postgres when `ADA_PG_CONNECTION_STRING` is set.

**HITL gate.** The approval step is a real interrupt (`interrupt_on`), not something the model is asked to do. The operator uses `OPERATOR_INTERRUPT_ON = {"run_security_tool": True}`. A standalone agent gets the same interrupt when its definition has `requires_approval`. The pipeline sets its own map for the exploit phase. When the graph interrupts, the bridge emits an `approval` event and waits for the TUI's `decision` reply.

**LLM.** `ada/src/providers.py` holds the provider table (Ollama local/cloud, OpenAI, Anthropic, OpenCode Zen, Command Code, custom OpenAI-compatible). Each entry speaks one of three protocols (`ollama`, `openai`, `anthropic`), so adding an OpenAI-compatible provider is one table row. `build_chat_model()` (called by `_resolve_model` in `agent.py`) reads `ADA_LLM_PROVIDER`, `ADA_LLM_MODEL`, `ADA_LLM_BASE_URL` and `ADA_LLM_API_KEY`. A model override of the form `<provider>:<model>` picks a provider. An unset provider means `ollama`, so older Ollama-only `.env` files keep working.

**Onboarding.** If no provider or model is configured, the bridge emits `onboarding` instead of the greeting. The Rust wizard (`src/onboard.rs`) asks for provider, URL, key and model, fetching models through the `list_models` op, then sends `save_config`. The bridge writes `.env` with `update_dotenv` in `ada/src/dotenv.py`, and that function is the only code that writes `.env`. Secrets (`SECRETS` in `dotenv.py`) go to the OS keychain via `keyring` instead (service `nova-secure`; LLM keys per provider as `ADA_LLM_API_KEY@<provider>`), and `load_dotenv` migrates plaintext secrets out of `.env`; plaintext `.env` is only the no-keychain fallback. `tests/conftest.py` swaps in an in-memory keyring so tests never touch the real vault. `/setup` and `nova-secure setup` (which passes `--setup` to the bridge) reopen the wizard. `/model` is session-only and never writes `.env`. `.env` is loaded from the current directory by `load_dotenv`, which every entry point calls.

**Tool pipeline: Execute → Parse → Persist.**
1. `tools/tool_registry.py`: `SecurityTool` definitions, each with command templates and the flags `sandbox`, `requires_tor` and `needs_raw_socket`. Agents never pass raw shell strings. Commands are built only from these templates.
2. `tools/executor.py`: `ToolExecutor` checks scope (`tools/scope.py`, deny by default; v2 onion addresses are rejected), then runs the command on a backend picked by `ADA_EXECUTION_BACKEND`:
   - `host` (default) runs a subprocess on this machine.
   - `container` uses `ContainerExecutionBackend`, which runs `docker run` on `ada-toolbox` with all capabilities dropped and the workspace mounted at `/work`. Host paths in the argv are rewritten to `/work/...`.
   - Tor routing kicks in for `.onion` targets and `requires_tor` tools, but only after the gate in `tor/verification.py` passes; there is no silent fallback to clearnet. `sandbox` tools run with `--network none`. Raw-socket tools run as root with only NET_RAW/NET_ADMIN.
3. `tools/parsing.py`: per-tool normalizers in `PARSERS` turn output into graph nodes (`types/graph.py`). Wrappers for specific tools live in `tools/wrappers/`.
4. `services/knowledge_graph.py`: `AttackGraph` is saved as JSON in the engagement. `middleware/graph_middleware.py` loads it automatically before an agent run and saves it after. `memory/` mirrors it into Neo4j and Qdrant, which are optional; without them the TUI falls back to the JSON graph.

`tools/agent_tools.py` exposes all of this to agents as LangChain tools (`run_security_tool`, `cve_lookup`, `mitre_lookup`, `query_attack_graph`, the onion/IOC tools, …). `build_tools()` binds the workspace into each tool through closures. Every invocation is appended to `<workspace>/.shannon/audit/tool_invocations.jsonl`.

**Engagements.** `engagement.py` stores one directory per engagement under `$ADA_ENGAGEMENTS` (default `./engagements`, gitignored). Each holds `engagement.json` (metadata + scope), `attack_graph.json`, `deliverables/`, `scratchpad/`, `scans/` and `reports/`. Switching engagements just points the tools at a different workspace.

**Plugins.** `core/plugin_loader.py` discovers tools from the `ada.tools` (or `cyberharness.tools`) entry-point group. Set `ADA_DISABLE_PLUGINS` to turn discovery off.

**Intel.** `services/cve_intelligence/` provides NVD, CISA-KEV, MITRE ATT&CK and ExploitDB clients, with results cached under `ADA_CACHE_DIR`. Reports are rendered from the Jinja templates in `ada/src/templates/`.

## Conventions and gotchas

- The project was forked from "Shannon", a TypeScript worker. Leftovers include the `.shannon/` directory names, "Mirrors apps/worker/..." docstrings and `create_shannon_backend`. The referenced TypeScript code no longer exists; don't go looking for it.
- `infra/` holds the Dockerfiles (toolbox, app, binary/vuln sandboxes, tor-browser) and `compose.yml`. Container-backend setup is documented in `infra/README.md`, and the full env-var reference is at the end of `SETUP.md`.
- Scope enforcement and the HITL gate are safety controls. Never weaken them to make a test pass.
