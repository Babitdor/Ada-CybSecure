# Nova-Secure

Nova-Secure is an autonomous security agent you talk to through a full-screen
terminal chat workstation: you describe a goal in natural language, the operator
plans, asks for approval before running anything intrusive, executes real security tools in a
sandbox, and live **Tasks / Assets / Findings** panes update from a persistent engagement attack
graph.

> [!IMPORTANT]
> Nova-Secure actively runs security tools against the targets you give it. Only point it at systems you
> are authorized to test. See [`SETUP.md`](./SETUP.md#7-safety-notes) for scope enforcement and
> human-in-the-loop approval details.

## Architecture

- **`ada/`** — the Python agent runtime: the conversational operator (`ada/src/operator.py`),
  specialist agents, tool registry, attack-graph data model, optional Neo4j/Qdrant memory, and
  the headless TUI controller (`ada/src/bridge.py`).
- **`crates/ada-cli/`** — the Rust `nova-secure` binary, which draws the TUI (ratatui). Bare `nova-secure`
  launches it and spawns the Python controller behind it; `nova-secure setup` re-runs the provider
  onboarding (written to `.env`), `nova-secure uninstall` removes `~/.ada/`.
- **`engagements/`** — the on-disk attack graph: one directory per engagement holding the
  scope manifest (`engagement.json`), scans, findings, reports, and deliverables.
- **`infra/`** — Dockerfiles and compose config for running the agent runtime and its sandboxed
  tool execution backend in containers. See [`infra/README.md`](./infra/README.md).

## Getting started

The TUI is the Rust `nova-secure` binary; everything behind the screen runs in Python, which
`nova-secure` starts as `python -m ada.src.bridge`. You need **both** a Python 3.11+ runtime
with the Python runtime installed and the Rust binary on `PATH`. Python errors are logged to
`~/.ada/tui.log`.

```bash
# 1. Install the Python agent runtime
pip install -e .

# 2. Build the Rust `nova-secure` CLI (the launcher)
cd crates/ada-cli
cargo build --release
```

Then launch it with bare `nova-secure`. `nova-secure setup` / `nova-secure uninstall` are the only
subcommands; everything else happens inside the chat workstation.

On first launch Nova-Secure asks which LLM provider to use: Ollama (local or cloud),
OpenAI, Anthropic, OpenCode Zen, Command Code, or a custom OpenAI-compatible
endpoint. It then asks for the endpoint, key and model, and saves them to `.env`.
`/setup` re-runs it. `/model` switches model for the current session only.

Full install, credential, and tool-sandbox setup: [`SETUP.md`](./SETUP.md).
Command/slash-command reference: [`USAGE.md`](./USAGE.md).

## Development

```bash
pip install -e .                              # editable install (Python runtime)
cd crates/ada-cli && cargo build --release     # Rust `nova-secure` binary
python -m pytest ada/src/tests/ -q            # offline and deterministic
cd crates/ada-cli && cargo test                # TUI rendering / key handling
```

The Python suite is offline and deterministic: no network, real tools, or LLM calls.
`test_bridge.py` covers the TUI controller, including a real stdio round trip.

## Safety

- **Scope is enforced.** Agents refuse any target outside an engagement's authorized
  domains/CIDRs.
- **Human-in-the-loop.** Intrusive tool calls pause for approval before they run.
- **Audit.** Every tool invocation is logged under `<workspace>/.shannon/audit/`.
- Only point Nova-Secure at systems you are authorized to test. Unauthorized scanning and exploitation of
  systems you do not own is illegal.

## License

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
