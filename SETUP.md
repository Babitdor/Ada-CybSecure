# ADA — Install & Setup

ADA is an AI security operator: specialist agents that run real security tools,
correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence,
and write deliverables. This guide gets the `ada` CLI working end to end.

## 1. Prerequisites

- **Python 3.11+** (you're on miniconda — fine)
- **Rust toolchain** (to build the `ada` CLI — `cargo build --release` in `crates/ada-cli`)
- **git**
- **Docker** — *optional*, only needed to run the scanning tools in a sandbox
  (recommended on Windows, where the Linux tools aren't natively installable)
- **Ollama** — Ada uses Ollama exclusively as its LLM provider (local daemon or
  Ollama Cloud). No other provider is supported.

## 2. Install the CLI

From the repo root:

```bash
pip install -e .
cd crates/ada-cli && cargo build --release
```

This builds the `ada` binary (`crates/ada-cli/target/release/ada`) and installs
the Python agent runtime editable (code edits take effect immediately, no
reinstall). Put the built binary on your PATH, or run it by full path. Verify:

```bash
ada --help
```

Bare `ada` (no arguments) launches the Sentinel TUI directly — that's the
primary interface. `ada setup` and `ada uninstall` are the only other
subcommands; everything else (running agents, checking tool health, running
the full pipeline, generating reports) happens as a slash command inside the
TUI — see [`USAGE.md`](./USAGE.md).

## 3. Configure the LLM (Ollama)

Create a `.env` in the repo root (it's auto-loaded from the current directory):

```ini
ADA_LLM_MODEL=deepseek-v4-flash:cloud
ADA_LLM_BASE_URL=https://ollama.com   # or http://localhost:11434 for a local daemon
ADA_LLM_API_KEY=...                    # only required for cloud endpoints (e.g. ollama.com)
```

For a local daemon, just run `ollama serve` and leave `ADA_LLM_BASE_URL` at its
default (`http://localhost:11434`) — no API key needed.

Check it from inside the TUI:
```
/tools
```
Shows the configured Ollama model/endpoint alongside tool and cache health.

## 4. Run an agent

Launch the TUI and run a specialist directly — **works immediately, no
security tools needed** (intelligence-only):
```bash
ada
```
```
/agent security-research "Apache 2.4.49"
```
This hits NVD + CISA-KEV + MITRE ATT&CK (cached after first use) and writes a
report under `./engagement/deliverables/`.

The scanning agents (`reconnaissance`, `vulnerability-assessment`,
`web-app-pentesting`, …) additionally need the CLI tools — see step 5.

## 5. Enable the scanning tools

`/tools` (inside the TUI) shows which tools are present. On Windows almost
none are installable natively, so use the **container backend**:

```bash
# build the toolbox image once (multi-GB; needs Docker)
docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
docker network create ada-egress
```
```ini
# in .env
ADA_EXECUTION_BACKEND=container
```
Then run any agent (`/agent reconnaissance example.com`) as usual — each tool
executes in an ephemeral, capability-dropped, resource-limited container on a
restricted network. See `infra/README.md` for the full sandbox and
egress-allowlist details.

(On Linux you can instead install tools on the host — e.g. `apt install nmap`,
ProjectDiscovery's installer for nuclei/subfinder — and skip the container.)

## 6. Sentinel workstation (TUI)

The full experience is a conversational, full-screen workstation: you talk to the
**operator**, it plans → asks approval → runs sandboxed tools, and live
**Tasks / Assets / Findings** panes update from a persistent engagement graph +
durable memory (Neo4j + Qdrant).

**Local:**
```bash
pip install -e .          # pulls textual + neo4j + qdrant-client[fastembed]
ada                       # bare `ada` launches the TUI
```
Inside the TUI:
```
/new acme example.com     # create engagement "acme" with example.com in scope
Analyze example.com       # operator proposes a plan, runs tools, pauses for
                           # approval before anything intrusive (approve/reject
                           # in the modal that pops up)
/agent --list              # list specialist agents
/pipeline <url> <repo>     # run the full 5-phase autonomous pipeline
/tools                      # tool / intel / cache health
/report [type]               # generate a deliverable
/import scan.xml            # ingest an existing scan, no scanning
/scope                      # show scope   /scope add 10.0.0.0/24   /scope all
/workspaces  /open acme  /help  /quit
```
Memory is optional — without Neo4j/Qdrant the TUI runs on the JSON attack graph.

**Fully in Docker** (`docker compose up`, then the TUI):
```bash
docker network create ada-egress
docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
docker compose -f infra/compose.yml up -d neo4j qdrant
docker compose -f infra/compose.yml run --rm sentinel
```
This brings up graph + vector memory and drops you into the workstation; tools run
in the sandboxed toolbox container. See `infra/README.md` for the sandbox details.

## 7. Safety notes

- **Scope is enforced.** Agents refuse any target outside the engagement's
  authorized domains/CIDRs. Widen it with `--scope-domain` / `--scope-cidr`, or
  disable with `--scope-all` (authorized testing only).
- **HITL.** Active/intrusive tool calls (in the TUI chat, `/agent`, and the
  exploit phase of `/pipeline`) pause for approval before running — a modal
  shows the tool and its arguments; Approve or Reject.
- **Audit.** Every tool invocation is logged to
  `<workspace>/.shannon/audit/tool_invocations.jsonl`.
- Only point ADA at systems you are authorized to test.

## Environment variable reference

| Var | Purpose |
|---|---|
| `ADA_LLM_MODEL` | Ollama model name (default: `deepseek-v4-flash:cloud`) |
| `ADA_LLM_BASE_URL` | Ollama endpoint (default: `http://localhost:11434`) |
| `ADA_LLM_API_KEY` | Required only for cloud Ollama endpoints (e.g. ollama.com) |
| `ADA_NVD_API_KEY` | Higher NVD (CVE) rate limits |
| `ADA_PG_CONNECTION_STRING` | Postgres checkpointer for durable pipeline resume (else in-memory) |
| `ADA_EXECUTION_BACKEND` | `host` (default) or `container` |
| `ADA_TOOLBOX_IMAGE` / `ADA_TOOLBOX_NETWORK` | Container backend image/network |
| `ADA_CACHE_DIR` | Intel cache location (default `~/.cache/ada`) |
