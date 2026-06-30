# ADA — Install & Setup

ADA is an AI security operator: specialist agents that run real security tools,
correlate findings in a shared attack graph, pull live CVE/ATT&CK intelligence,
and write deliverables. This guide gets the `ada` CLI working end to end.

## 1. Prerequisites

- **Python 3.11+** (you're on miniconda — fine)
- **git**
- **Docker** — *optional*, only needed to run the scanning tools in a sandbox
  (recommended on Windows, where the Linux tools aren't natively installable)
- An **LLM** — either an Anthropic API key **or** an Ollama endpoint

## 2. Install the CLI

From the repo root:

```bash
pip install -e .
```

This installs an `ada` command on your PATH (editable — code edits take effect
immediately, no reinstall). Verify:

```bash
ada --help
ada agent --list
```

## 3. Configure the LLM

Create a `.env` in the repo root (it's auto-loaded from the current directory).
Pick **one** provider:

**Option A — Anthropic (Claude):**
```ini
ANTHROPIC_API_KEY=sk-ant-...
# optional, higher CVE rate limits:
SHANNON_NVD_API_KEY=...
```

**Option B — Ollama (local or cloud):**
```ini
SHANNON_LLM_PROVIDER=ollama
SHANNON_LLM_MODEL=deepseek-v4-flash:cloud
SHANNON_LLM_BASE_URL=https://ollama.com   # or http://localhost:11434 for local
SHANNON_LLM_API_KEY=...                    # only for ollama.com cloud
```

Check it:
```bash
ada tools doctor
```
(With Ollama, the `LLM API key: unset` line refers to the Anthropic key and can
be ignored.)

## 4. Run an agent

**Works immediately — no security tools needed** (intelligence only):
```bash
ada agent security-research --target "Apache 2.4.49"
```
This hits NVD + CISA-KEV + MITRE ATT&CK (cached after first use) and writes a
report under `./engagement/deliverables/`.

The scanning agents (`reconnaissance`, `vulnerability-assessment`,
`web-app-pentesting`, …) additionally need the CLI tools — see step 5.

## 5. Enable the scanning tools

`ada tools doctor` shows which tools are present. On Windows almost none are
installable natively, so use the **container backend**:

```bash
# build the toolbox image once (multi-GB; needs Docker)
docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
docker network create ada-egress

# then run any agent with tools executed inside the sandbox
ADA_EXECUTION_BACKEND=container ada agent reconnaissance \
    --target example.com --workspace ./engagement
```

Each tool then runs in an ephemeral, capability-dropped, resource-limited
container on a restricted network. See `infra/README.md` for the full sandbox
and egress-allowlist details.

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
ada tui                   # or: sentinel
```
Inside the TUI:
```
/new acme example.com     # create engagement "acme" with example.com in scope
Analyze example.com       # operator proposes a plan → type "yes" to run
/import scan.xml          # ingest an existing scan, no scanning
/scope                    # show scope   /scope add 10.0.0.0/24   /scope all
/workspaces  /open acme  /help  /quit
```
Memory is optional — without Neo4j/Qdrant the TUI runs on the JSON attack graph.

**Fully in Docker** (`docker compose up`, then the TUI):
```bash
docker network create ada-egress
docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
docker compose -f infra/compose.yml up -d neo4j qdrant
ANTHROPIC_API_KEY=... docker compose -f infra/compose.yml run --rm sentinel
```
This brings up graph + vector memory and drops you into the workstation; tools run
in the sandboxed toolbox container. See `infra/README.md` for the sandbox details.

## 7. Safety notes

- **Scope is enforced.** Agents refuse any target outside the engagement's
  authorized domains/CIDRs. Widen it with `--scope-domain` / `--scope-cidr`, or
  disable with `--scope-all` (authorized testing only).
- **HITL.** Intrusive agents (web-app-pentesting, exploit-chaining) pause for
  approval before each tool run.
- **Audit.** Every tool invocation is logged to
  `<workspace>/.shannon/audit/tool_invocations.jsonl`.
- Only point ADA at systems you are authorized to test.

## Environment variable reference

| Var | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | Claude API key (Anthropic provider) |
| `SHANNON_LLM_PROVIDER=ollama` | Use Ollama instead of Anthropic |
| `SHANNON_LLM_MODEL` / `_BASE_URL` / `_API_KEY` | Ollama config |
| `SHANNON_NVD_API_KEY` | Higher NVD (CVE) rate limits |
| `ADA_EXECUTION_BACKEND` | `host` (default) or `container` |
| `ADA_TOOLBOX_IMAGE` / `ADA_TOOLBOX_NETWORK` | Container backend image/network |
| `ADA_CACHE_DIR` | Intel cache location (default `~/.cache/ada`) |
