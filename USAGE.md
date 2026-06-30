# ADA Usage Guide

ADA is an AI Security Operator — autonomous agents that run security tools, correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence, and write deliverables.

The `ada` command is a **Rust binary** (`crates/ada-cli`) that wraps the Python agent runtime. Ada is **TUI-first**: bare `ada` launches the chat workstation directly. `ada setup` and `ada uninstall` are the only other subcommands — everything else (running agents, checking tool health, running the full pipeline, generating reports) happens as a **slash command inside the TUI**.

---

## Quick Start

```bash
# Build the CLI (from crates/ada-cli)
cargo build --release

# Launch the TUI (bare `ada`, no subcommand)
ada
```

Inside the TUI:
```
/new acme example.com          # create an engagement, scope = example.com
Analyze example.com             # talk to the operator in natural language
/agent --list                   # or run a specialist agent directly
/tools                          # check tool/intel/cache health
/pipeline <url> <repo>          # or run the full 5-phase autonomous pipeline
/report                         # generate a deliverable
```

---

## `ada` — TUI (Sentinel Workstation)

Launches the full-screen Textual TUI. You talk to the operator in natural language; it plans, **pauses for approval before running any intrusive tool** (a modal shows the tool + args — Approve or Reject), and live **Tasks / Assets / Findings** panes update from the engagement graph as it works.

**Slash commands:**

| Command | Description |
|---|---|
| `/new <name> [scope...]` | Create/open an engagement (scope = domains or CIDRs) |
| `/open <name>` | Open an existing engagement |
| `/workspaces` | List engagements |
| `/scope` | Show scope |
| `/scope add <x>` | Add to scope |
| `/scope all` | Disable scope enforcement |
| `/import <path>` | Import a scan file into the graph |
| `/agent --list` | List the specialist agents |
| `/agent <name> <target>` | Run one specialist agent against a target (approval-gated) |
| `/tools` | Tool / intel / cache health report |
| `/pipeline <url> <repo>` | Run the full 5-phase autonomous web-pentest pipeline |
| `/report [type]` | Generate a report (technical\|executive\|scorecard) |
| `/circuit` | Verify Tor + rotate circuit |
| `/vnc` | Open Tor Browser (noVNC) |
| `/help` | Show help |
| `/quit` | Exit |

**Keyboard shortcuts:** `Ctrl+C` / `Ctrl+D` to quit, `Ctrl+R` for report, `Ctrl+T` for Tor circuit, `Ctrl+B` for Tor Browser.

### `/agent` — run a specialist directly

```
/agent --list
/agent security-research "Apache 2.4.49"
/agent reconnaissance example.com
```
Same approval gate as the chat operator — pauses on the first intrusive tool call if the agent requires it.

### `/pipeline` — full autonomous pentest

```
/pipeline https://example.com /path/to/repo
```
Runs the 5-phase flow (pre-recon → recon → vulnerability analysis → exploitation → report) against an open engagement. The exploit phase pauses for approval before any write/execute action.

### `/report` — generate a deliverable

```
/report                 # technical (default)
/report executive
/report scorecard
```
Written to `<engagement>/reports/`. (`--push defectdojo` / DefectDojo integration is currently only reachable via the internal `python -m ada.src.main report` path — not yet wired into `/report`.)

---

## `ada setup` — Credential Wizard

Interactive wizard to configure your Ollama connection.

```bash
ada setup
```

## `ada uninstall` — Remove All Data

Remove all ADA data, configurations, and cached credentials from `~/.ada/`.

```bash
ada uninstall
```

---

## Environment Variables

Ada uses **Ollama exclusively** — there is no Anthropic/Bedrock/Vertex fallback.

| Variable | Description |
|---|---|
| `ADA_LLM_MODEL` | Ollama model name (default: `deepseek-v4-flash:cloud`) |
| `ADA_LLM_BASE_URL` | Ollama endpoint (default: `http://localhost:11434`; use `https://ollama.com` for cloud) |
| `ADA_LLM_API_KEY` | Required only for cloud Ollama endpoints |
| `ADA_NVD_API_KEY` | Higher NVD (CVE lookup) rate limits |
| `ADA_PG_CONNECTION_STRING` | Postgres checkpointer for durable pipeline resume (else in-memory) |
| `ADA_EXECUTION_BACKEND` | Set to `container` to run tools in a Docker sandbox (default: `host`) |

Set these in a `.env` file in the repo root (auto-loaded), or export them directly.

---

## Internal / scripting interface

`python -m ada.src.main` exposes the same functionality (`agent`, `tools`, `report`, pipeline-mode `--url`/`--repo`) as plain CLI subcommands, kept for scripts and tests that don't want to go through Textual. This is not the supported user-facing interface — use the TUI.
