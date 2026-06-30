# Ada — AI Security Operator

Ada is an autonomous security agent you talk to. The primary interface is **Sentinel**, a
full-screen terminal chat workstation: you describe a goal in natural language, the operator
plans, asks for approval before running anything intrusive, executes real security tools in a
sandbox, and live **Tasks / Assets / Findings** panes update from a persistent engagement attack
graph.

> [!IMPORTANT]
> Ada actively runs security tools against the targets you give it. Only point it at systems you
> are authorized to test. See [`SETUP.md`](./SETUP.md#7-safety-notes) for scope enforcement and
> human-in-the-loop approval details.

## Architecture

- **`ada/`** — the Python agent runtime: the conversational operator (`ada/src/operator.py`),
  specialist agents, tool registry, attack-graph data model, optional Neo4j/Qdrant memory, and
  the Textual TUI (`ada/src/tui/app.py`).
- **`crates/ada-cli/`** — the Rust `ada` binary. Running bare `ada` launches the TUI directly;
  `ada setup` runs the credential wizard, `ada uninstall` removes local Ada data.
- **`infra/`** — Dockerfiles and compose config for running the agent runtime and its sandboxed
  tool execution backend in containers. See [`infra/README.md`](./infra/README.md).

## Getting started

```bash
cd crates/ada-cli
cargo build --release
./target/release/ada      # launches the Sentinel TUI
```

Full install, credential, and tool-sandbox setup: [`SETUP.md`](./SETUP.md).
Command/slash-command reference: [`USAGE.md`](./USAGE.md).

## Safety

- **Scope is enforced.** Agents refuse any target outside an engagement's authorized
  domains/CIDRs.
- **Human-in-the-loop.** Intrusive tool calls pause for approval before they run.
- **Audit.** Every tool invocation is logged under `<workspace>/.shannon/audit/`.
- Only point Ada at systems you are authorized to test. Unauthorized scanning and exploitation of
  systems you do not own is illegal.

## License

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
