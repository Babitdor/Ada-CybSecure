# ada — sandboxed execution & packaging (Phase 3)

Security tools no longer run on the host. Each tool invocation runs in an
**ephemeral, capability-dropped, resource-bounded container** on a restricted
network — the model used by autonomous pentest frameworks like PentAGI and the
sandboxing posture recommended by the NVIDIA AI Red Team (least privilege,
workspace-only writes, egress allowlist, ephemeral sandboxes).

## Images

| Image | File | Purpose |
|---|---|---|
| `ada-toolbox:latest` | `infra/toolbox.Dockerfile` | Kali-based image with the full registry toolset (nmap, nuclei, ffuf, sqlmap, …). Large, multi-GB. |
| `ada-app:latest` | `infra/app.Dockerfile` | Python agent runtime + the Rust `nova-secure` TUI (default command). Replaces the stale root `Dockerfile`. |
| `ada-binary-sandbox:latest` | `infra/binary-sandbox.Dockerfile` | Air-gapped (`--network none`) static/dynamic binary analysis: yara, radare2, capa, strace, ltrace. |
| `ada-vuln-sandbox:latest` | `infra/vuln-sandbox.Dockerfile` | Air-gapped exploit validation (Metasploit). |
| `ada-tor-browser:latest` | `infra/tor-browser.Dockerfile` | Firefox ESR + Playwright + noVNC (interactive dark-web browsing on `:6080`). |

## Tor & sandbox routing

`ToolExecutor` picks per-run network isolation automatically:

- **Tor** — when a target is a v3 `.onion`, the agent is `requires_tor`, or the
  executor is in Tor mode, the run is placed on the `ada-tor` network with
  `SOCKS_PROXY`/`HTTP_PROXY` pointed at the `tor-proxy` sidecar. **The Tor
  verification gate (`ada.src.tor.verification`) must pass first** — a failed
  check hard-blocks the run (no silent clearnet). v2 onion addresses are
  rejected by the scope gate.
- **Sandbox** — tools flagged `sandbox=True` (radare2, capa, strace, ltrace,
  metasploit) run with `--network none` in the binary-/vuln-sandbox image.

```bash
docker network create ada-egress          # default tool egress
docker compose -f infra/compose.yml up -d tor-proxy neo4j qdrant
docker build -f infra/binary-sandbox.Dockerfile -t ada-binary-sandbox:latest .
docker build -f infra/vuln-sandbox.Dockerfile   -t ada-vuln-sandbox:latest .
# interactive Tor Browser (opt-in profile), reachable at http://localhost:6080
docker compose -f infra/compose.yml --profile tor-browser up -d tor-browser
```

## How execution works

`ada.src.tools.executor.ToolExecutor` picks its backend from
`ADA_EXECUTION_BACKEND`:

- `host` (default) — `HostExecutionBackend`, subprocess on the host (dev use).
- `container` — `ContainerExecutionBackend`, which wraps each tool command as:

  ```
  docker run --rm --network ada-egress --cap-drop ALL --security-opt no-new-privileges \
    -u 1000:1000 --memory 2g --cpus 2 --pids-limit 512 \
    -v <workspace>:/work -w /work ada-toolbox:latest <tool> <args...>
  ```

  Host workspace paths in the tool argv (e.g. the `{output}` file) are rewritten
  to their in-container `/work/...` location automatically. The scope check and
  audit logging from Phase 2 still run in `ToolExecutor` regardless of backend.

## Quick start

```bash
# 1. Restricted network (see "Egress allowlist" to make it default-deny)
docker network create ada-egress

# 2. Build images
docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
docker build -f infra/app.Dockerfile     -t ada-app:latest .

# 3. Run an agent (toolbox launched per scan via the mounted docker socket)
docker compose -f infra/compose.yml run --rm ada \
  python -m ada.src.main agent reconnaissance --target example.com --workspace /engagement
```

Or run a single tool directly in the sandbox:

```bash
ADA_EXECUTION_BACKEND=container python -m ada.src.main tools doctor
```

## Configuration (env)

| Var | Default | Meaning |
|---|---|---|
| `ADA_EXECUTION_BACKEND` | `host` | `host` or `container` |
| `ADA_TOOLBOX_IMAGE` | `ada-toolbox:latest` | toolbox image |
| `ADA_TOOLBOX_NETWORK` | `ada-egress` | docker network for tool runs |
| `ADA_TOOLBOX_MEMORY` / `ADA_TOOLBOX_CPUS` / `ADA_TOOLBOX_PIDS` | `2g` / `2` / `512` | resource limits |
| `ADA_TOOLBOX_USER` | `1000:1000` | uid:gid inside the container |
| `ADA_DOCKER_BIN` | `docker` | use `podman` for rootless |
| `ADA_CACHE_DIR` | `~/.cache/ada` | intel cache (MITRE/KEV) |

## Egress allowlist (default-deny)

`docker network create ada-egress` gives a normal bridge with **full** outbound
access. For a real allowlist (only authorized targets + intel APIs: NVD, MITRE,
CISA, ExploitDB), put the toolbox on an `--internal` network and route outbound
through a filtering proxy/firewall sidecar:

1. `docker network create --internal ada-egress`
2. Run an egress proxy (e.g. tinyproxy / squid with an allow-list, or a
   firewall container) attached to both `ada-egress` and a NAT network.
3. Set `HTTP_PROXY`/`HTTPS_PROXY` (and the target allowlist) for the toolbox.

This keeps a compromised tool from exfiltrating data or pivoting off-scope, on
top of the in-app `Scope` check that already refuses out-of-scope targets.

## Notes

- The toolbox image is intentionally **not** built in CI by default (multi-GB).
  Rebuild it when the tool registry changes.
- `podman` works as a drop-in: set `ADA_DOCKER_BIN=podman` (rootless, no socket
  mount needed).
