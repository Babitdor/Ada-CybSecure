# Nova-Secure — Install & Setup

Nova-Secure is an AI security operator: specialist agents that run real security tools,
correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence,
and write deliverables. This guide gets the `nova-secure` CLI working end to end.

## 1. Prerequisites

- **Python 3.11+** (you're on miniconda — fine)
- **Rust toolchain** (to build the `nova-secure` CLI — `cargo build --release` in `crates/ada-cli`)
- **git**
- **Docker** — *optional*, only needed to run the scanning tools in a sandbox
  (recommended on Windows, where the Linux tools aren't natively installable)
- **An LLM provider**: Ollama (local or cloud), OpenAI, Anthropic, OpenCode Zen,
  Command Code, or any OpenAI-compatible endpoint. You pick it on first launch.

## 2. Install the CLI

From the repo root:

```bash
pip install -e .
cd crates/ada-cli && cargo build --release
```

This builds the `nova-secure` binary (`crates/ada-cli/target/release/ada`) and installs
the Python agent runtime editable (code edits take effect immediately, no
reinstall). Put the built binary on your PATH, or run it by full path. Verify:

```bash
nova-secure --help
```

Bare `nova-secure` (no arguments) launches the Nova-Secure TUI directly — that's the
primary interface. `nova-secure setup` and `nova-secure uninstall` are the only other
subcommands; everything else (running agents, checking tool health, running
the full pipeline, generating reports) happens as a slash command inside the
TUI — see [`USAGE.md`](./USAGE.md).

## 3. Configure the LLM provider

The first time you run `nova-secure` in a directory with no LLM settings, it opens an
onboarding wizard: pick a provider, confirm the base URL, enter the API key, then
pick a model from the provider's live model list (or type a model id). The
settings are saved to `.env` in the current directory, which `nova-secure` loads on every
launch. Run `nova-secure` from the same directory afterwards.

API keys and passwords (`ADA_LLM_API_KEY`, `ADA_NVD_API_KEY`, `ADA_NEO4J_PASSWORD`,
`ADA_TOR_CONTROL_PASSWORD`) are not kept in `.env`: they go to the OS keychain (Windows
Credential Manager, macOS Keychain, Secret Service on Linux), encrypted for your user
account under the service name `nova-secure`. LLM keys are stored per provider. A key you
type into `.env` by hand is moved into the keychain and removed from the file on the next
launch. With no keychain (e.g. a headless container) the key stays in `.env`, owner-only,
and the wizard warns you. A real environment variable always takes precedence.

| Provider (`ADA_LLM_PROVIDER`) | Default base URL | Key |
|---|---|---|
| Ollama, local daemon (`ollama`) | `http://localhost:11434` | none |
| Ollama Cloud (`ollama-cloud`) | `https://ollama.com` | required |
| OpenAI (`openai`) | `https://api.openai.com/v1` | required |
| Anthropic (`anthropic`) | `https://api.anthropic.com` | required |
| OpenCode Zen (`opencode`) | `https://opencode.ai/zen/v1` | required |
| Command Code (`commandcode`) | `https://api.commandcode.ai/provider/v1` | required (Provider plan) |
| Custom OpenAI-compatible endpoint (`custom`) | you supply it | optional |

To change provider later, run `/setup` inside the TUI or `nova-secure setup` from the shell.
You can also edit `.env` by hand; see the variable reference below.

For a local Ollama daemon, run `ollama serve` first. Check the result from inside
the TUI with `/tools`, which shows the active provider, model and endpoint.

## 4. Run an agent

Launch the TUI and run a specialist directly — **works immediately, no
security tools needed** (intelligence-only):
```bash
nova-secure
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

## 6. Nova-Secure workstation (TUI)

The full experience is a conversational, full-screen workstation: you talk to the
**operator**, it plans → asks approval → runs sandboxed tools, and live
**Tasks / Assets / Findings** panes update from a persistent engagement graph +
durable memory (Neo4j + Qdrant).

**Local:**
```bash
pip install -e .          # pulls neo4j + qdrant-client[fastembed]
nova-secure                       # bare `nova-secure` launches the TUI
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
docker compose -f infra/compose.yml run --rm ada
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
- Only point Nova-Secure at systems you are authorized to test.

## Environment variable reference

| Var | Purpose |
|---|---|
| `ADA_LLM_PROVIDER` | `ollama`, `ollama-cloud`, `openai`, `anthropic`, `opencode`, `commandcode` or `custom` (default: `ollama`) |
| `ADA_LLM_MODEL` | Model id at that provider (default: `deepseek-v4-flash:cloud`) |
| `ADA_LLM_BASE_URL` | API base URL (default: the provider's) |
| `ADA_LLM_API_KEY` | API key (not needed for a local Ollama daemon) |
| `ADA_NVD_API_KEY` | Higher NVD (CVE) rate limits |
| `ADA_PG_CONNECTION_STRING` | Postgres checkpointer for durable pipeline resume (else in-memory) |
| `ADA_EXECUTION_BACKEND` | `host` (default) or `container` |
| `ADA_TOOLBOX_IMAGE` / `ADA_TOOLBOX_NETWORK` | Container backend image/network |
| `ADA_CACHE_DIR` | Intel cache location (default `~/.cache/ada`) |
