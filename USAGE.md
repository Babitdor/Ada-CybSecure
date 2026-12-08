# Nova-Secure Usage Guide

Nova-Secure is an AI security operator — autonomous agents that run security tools, correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence, and write deliverables.

The `nova-secure` command is a **Rust binary** (`crates/ada-cli`) that wraps the Python agent runtime. Nova-Secure is **TUI-first**: bare `nova-secure` launches the chat workstation directly. `nova-secure setup` and `nova-secure uninstall` are the only other subcommands — everything else (running agents, checking tool health, running the full pipeline, generating reports) happens as a **slash command inside the TUI**.

---

## Quick Start

```bash
# Build the CLI (from crates/ada-cli)
cargo build --release

# Launch the TUI (bare `nova-secure`, no subcommand)
nova-secure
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

## `nova-secure` — TUI (Nova-Secure Workstation)

Launches the full-screen TUI (Rust/ratatui, with the Python runtime behind it). You talk to the operator in natural language; it plans, **pauses for approval before running any intrusive tool** (a modal shows the tool + args — Approve or Reject), and live **Tasks / Assets / Findings** panes update from the engagement graph as it works.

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
| `/model [name]` | Switch model; `/model` opens a picker of the provider's models |
| `/setup` | Re-run the provider onboarding (provider, endpoint, key, model) |
| `/tools` | Tool / intel / cache health report |
| `/pipeline <url> <repo>` | Run the full 5-phase autonomous web-pentest pipeline |
| `/report [type]` | Generate a report (technical\|executive\|scorecard) |
| `/circuit` | Verify Tor + rotate circuit |
| `/vnc` | Open Tor Browser (noVNC) |
| `/monitor` | Open the monitor drawer (Tasks tab) |
| `/tasks` `/assets` `/findings` | Open the monitor drawer on that tab |
| `/help` | Show help |
| `/quit` | Exit |

**Keyboard shortcuts:** `Ctrl+C` / `Ctrl+D` to quit, `Ctrl+G` for the monitor drawer, `Ctrl+R` for report, `Ctrl+T` for Tor circuit, `Ctrl+B` for Tor Browser, `PgUp`/`PgDn` to scroll the transcript, `↑`/`↓` for input history. In the approval modal: `y`/`Enter` approve, `n`/`Esc` reject.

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

### `/model` — switch model

```
/model                            # picker: the provider's live model list, up/down + Enter
/model glm-5.3-flash:cloud        # switch directly to a known model
```
The list comes from the configured provider's models endpoint. Your current model
is pre-highlighted, and the statusbar shows `provider/model`. The switch is
runtime-only: it sets `ADA_LLM_MODEL` for the session and rebuilds the operator on
the next turn, so `.env` is never written. Use `/setup` to change the saved model.

---

## `nova-secure setup` — Provider Onboarding

Opens the TUI on the onboarding wizard, the same one `nova-secure` shows on first launch
and `/setup` opens: provider → base URL → API key → model. It writes
`ADA_LLM_PROVIDER`, `ADA_LLM_MODEL`, `ADA_LLM_BASE_URL` (only if it differs from the
provider default) and `ADA_LLM_API_KEY` into `.env` in the current directory,
keeping every other line. Run it from the directory you launch `nova-secure` in, because
that's where `.env` is read.

```bash
nova-secure setup
```

## `nova-secure uninstall` — Remove Local Data

Removes `~/.ada/` (the TUI log and local state). Engagements and `.env` are left alone.

```bash
nova-secure uninstall
```

---

## Environment Variables

The onboarding wizard writes the `ADA_LLM_*` variables; you can also set them by hand.

| Variable | Description |
|---|---|
| `ADA_LLM_PROVIDER` | `ollama`, `ollama-cloud`, `openai`, `anthropic`, `opencode`, `commandcode` or `custom` (default: `ollama`) |
| `ADA_LLM_MODEL` | Model id at that provider (default: `deepseek-v4-flash:cloud`) |
| `ADA_LLM_BASE_URL` | API base URL (default: the provider's) |
| `ADA_LLM_API_KEY` | API key (not needed for a local Ollama daemon) |
| `ADA_NVD_API_KEY` | Higher NVD (CVE lookup) rate limits |
| `ADA_PG_CONNECTION_STRING` | Postgres checkpointer for durable pipeline resume (else in-memory) |
| `ADA_EXECUTION_BACKEND` | Set to `container` to run tools in a Docker sandbox (default: `host`) |

Set these in a `.env` file in the repo root (auto-loaded), or export them directly.

---

## Internal / scripting interface

`python -m ada.src.main` exposes the same functionality (`agent`, `tools`, `report`, pipeline-mode `--url`/`--repo`) as plain CLI subcommands, kept for scripts and tests that don't want to go through the TUI. This is not the supported user-facing interface — use the TUI.
