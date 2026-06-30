# ADA CLI Usage Guide

ADA is an AI Security Operator — autonomous agents that run security tools, correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence, and write deliverables.

The `ada` command is a **Rust binary** that wraps the Python backend. Everything goes through it.

---

## Quick Start

```bash
# See all commands
ada --help

# Launch the full-screen TUI workstation
ada tui

# Run a single agent against a target
ada agent reconnaissance --target example.com

# Check tool/intel/cache health
ada tools doctor

# Run the full pentest pipeline
ada start --url https://example.com --repo /path/to/repo
```

---

## Commands

### `ada tui` — Sentinel Workstation

Launches the full-screen Textual TUI. You talk to the operator in natural language, it plans, asks approval, runs sandboxed tools, and live panes update from the engagement graph.

**Slash commands inside the TUI:**

| Command | Description |
|---|---|
| `/new <name> [scope...]` | Create/open an engagement (scope = domains or CIDRs) |
| `/open <name>` | Open an existing engagement |
| `/workspaces` | List engagements |
| `/scope` | Show scope |
| `/scope add <x>` | Add to scope |
| `/scope all` | Disable scope enforcement |
| `/import <path>` | Import a scan file into the graph |
| `/report [type]` | Generate a report (technical\|executive\|scorecard) |
| `/circuit` | Verify Tor + rotate circuit |
| `/vnc` | Open Tor Browser (noVNC) |
| `/help` | Show help |
| `/quit` | Exit |

**Keyboard shortcuts:** `Ctrl+C` / `Ctrl+D` to quit, `Ctrl+R` for report, `Ctrl+T` for Tor circuit, `Ctrl+B` for Tor Browser.

---

### `ada agent` — Run a Specialist Agent

Run a single standalone security agent against a target.

```bash
# List available agents
ada agent --list

# Run an agent
ada agent <name> --target <target> [options]
```

**Options:**

| Flag | Description |
|---|---|
| `-t, --target <target>` | Target domain / URL / host (required) |
| `-w, --workspace <dir>` | Workspace directory (default: `./engagement`) |
| `--model <id>` | Override the LLM model |
| `--asn <asn>` | Target ASN (reconnaissance agent) |
| `--cidr <cidr>` | Target CIDR (reconnaissance agent) |
| `--scope-domain <d>` | Add in-scope domain (repeatable) |
| `--scope-cidr <c>` | Add in-scope CIDR (repeatable) |
| `--scope-all` | Disable scope enforcement |

**Examples:**
```bash
ada agent --list
ada agent security-research --target "Apache 2.4.49"
ada agent reconnaissance --target example.com --workspace ./engagement
ada agent web-app-pentesting --target https://example.com --scope-domain example.com
```

---

### `ada tools` — Health Check

Reports tool availability, intelligence source status, and cache health.

```bash
ada tools doctor
```

Shows:
- Which security tools are on PATH (nmap, nuclei, etc.)
- Plugin discovery status
- NVD API key status
- LLM API key status
- Cache health (MITRE ATT&CK, CISA KEV)

---

### `ada report` — Generate Reports

Render an engagement's findings into a deliverable.

```bash
ada report --engagement <name> [options]
```

**Options:**

| Flag | Description |
|---|---|
| `-e, --engagement <name>` | Engagement name (required) |
| `-t, --type <type>` | Report type: `technical`, `executive`, or `scorecard` (default: technical) |
| `-f, --format <fmt>` | Output format: `md`, `csv`, or `pdf` (default: md) |
| `--model <id>` | Model name to stamp in the report |
| `--push defectdojo` | Push report to DefectDojo |
| `--url <url>` | DefectDojo base URL |
| `--dd-api-key <key>` | DefectDojo API token |
| `--dd-engagement-id <id>` | DefectDojo engagement ID |

**Examples:**
```bash
ada report -e my-engagement
ada report -e my-engagement -t executive -f pdf
ada report -e my-engagement --push defectdojo --url https://dd.example.com --dd-api-key xxx --dd-engagement-id 5
```

---

### `ada start` — Full Pentest Pipeline

Launch a complete autonomous pentest scan.

```bash
ada start --url <url> --repo <path> [options]
```

**Options:**

| Flag | Description |
|---|---|
| `-u, --url <url>` | Target web application URL (required) |
| `-r, --repo <path>` | Path to cloned repository (required) |
| `-c, --config <path>` | YAML configuration file |
| `-o, --output <path>` | Copy deliverables to this directory after run |
| `-w, --workspace <name>` | Named workspace (auto-resumes if exists) |
| `--pipeline-testing` | Use minimal prompts for fast testing |
| `--debug` | Preserve worker container after exit |

**Examples:**
```bash
ada start -u https://example.com -r ./my-repo
ada start -u https://example.com -r /path/to/repo -c config.yaml -w q1-audit
ada start -u https://example.com -r ./repo --pipeline-testing
```

---

### `ada build` — Build Docker Image

Build the worker/toolbox Docker image locally.

```bash
ada build [--no-cache]
```

---

### `ada stop` — Stop Containers

Stop all running workers and infrastructure.

```bash
ada stop [--clean]
```

`--clean` also removes Temporal data (prompts for confirmation).

---

### `ada status` — System Status

Show running workers and Temporal health.

```bash
ada status
```

---

### `ada logs` — Tail Workflow Logs

Tail a workspace's workflow log in real-time.

```bash
ada logs <workspace-id>
```

---

### `ada workspaces` — List Workspaces

List all existing workspaces.

```bash
ada workspaces
```

---

### `ada setup` — Credential Wizard

Interactive wizard to configure your AI provider credentials.

```bash
ada setup
```

Supports: Anthropic (Claude Direct), Custom Base URL, AWS Bedrock, Google Vertex AI.

---

### `ada uninstall` — Remove All Data

Remove all ADA data, configurations, and API keys.

```bash
ada uninstall
```

---

### `ada info` — Splash Screen

Display the ADA splash banner.

```bash
ada info
```

---

## Pipeline Mode (No Subcommand)

If you pass `--url` and `--repo` without a subcommand, it runs the full pentest pipeline directly:

```bash
ada --url https://example.com --repo /path/to/repo [options]
```

This is equivalent to `ada start` but uses the Python pipeline directly without Docker orchestration.

---

## Environment Variables

| Variable | Description |
|---|---|
| `ANTHROPIC_API_KEY` | Anthropic API key (required for Claude) |
| `SHANNON_LLM_PROVIDER` | Set to `ollama` to use Ollama instead of Anthropic |
| `SHANNON_LLM_MODEL` | Ollama model name |
| `SHANNON_LLM_BASE_URL` | Ollama endpoint URL |
| `SHANNON_LLM_API_KEY` | Ollama API key (for cloud endpoints) |
| `SHANNON_NVD_API_KEY` | NVD API key (higher rate limits for CVE lookups) |
| `ADA_EXECUTION_BACKEND` | Set to `container` to run tools in Docker sandbox |

---

## Configuration File (`~/.ada/config.toml`)

Created by `ada setup`. Example:

```toml
[anthropic]
api_key = "sk-ant-..."
```

---

## Examples

```bash
# Full workflow: TUI mode
ada tui
# Inside TUI: /new my-engagement example.com
# Then: "Scan example.com for open ports"

# Quick agent run
ada agent security-research --target "Apache 2.4.49"

# Full pipeline with Docker
ada build
ada start -u https://example.com -r ./target-repo -w my-audit

# Check status and get report
ada status
ada report -e my-audit -t executive -f pdf
```