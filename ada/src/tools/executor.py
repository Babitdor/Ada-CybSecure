"""Tool execution layer.

Turns a registered :class:`~ada.src.tools.tool_registry.SecurityTool` plus a
target into an actual, parseable run:

    ToolExecutor.run("nmap", "scanme.example.com")
        → builds  `nmap -sV -sC -p- -oX <scratch>/nmap_*.xml scanme.example.com`
        → executes via an ExecutionBackend (host now; container later)
        → returns a structured ExecuteResult (stdout + output_file + timing)

The command is constructed from the registry's ``command_template`` — agents
never pass a raw shell string, so only known tools with known flag shapes run.
This is the "Execute" stage of the Execute → Parse → Persist pipeline; parsing
lives in :mod:`ada.src.tools.parsing`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shlex
import shutil
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, AsyncIterator, Protocol

from ada.src.tools.tool_registry import SecurityTool, ToolRegistry

if TYPE_CHECKING:
    from ada.src.tools.scope import Scope

logger = logging.getLogger(__name__)

__all__ = [
    "ExecuteResult",
    "ExecutionBackend",
    "HostExecutionBackend",
    "ContainerExecutionBackend",
    "ToolExecutor",
    "ToolExecutionError",
    "default_backend",
]

# Map a ToolCommand.output_format to a file extension for the {output} file.
_FORMAT_EXT = {"xml": "xml", "json": "json", "jsonl": "jsonl", "text": "txt"}

_DEFAULT_TIMEOUT_S = 300


class ToolExecutionError(Exception):
    """Raised when a command cannot be built (missing tool/placeholder)."""


@dataclass
class ExecuteResult:
    """Structured result of running a security tool."""

    tool: str
    command: list[str]
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    output_file: str | None = None  # path to the tool's structured output, if any
    duration_ms: int = 0
    error: str | None = None  # set when the run could not complete
    streamed: bool = False  # True when stdout/stderr were tailed line-by-line

    @property
    def ok(self) -> bool:
        return self.error is None and self.exit_code == 0

    @property
    def command_str(self) -> str:
        return " ".join(self.command)


# ── Execution backends ────────────────────────────────────────────────


async def _exec_iter(
    command: list[str], *, cwd: str | None, timeout: int, env: dict[str, str] | None = None
) -> AsyncIterator[tuple[str | None, str]]:
    """Run an argv list, yielding ``(stream, line)`` as output arrives.

    Reading both pipes with concurrent ``readline()`` tasks (not
    ``communicate()``) is what lets a long-running tool surface a live tail
    instead of buffering everything until process exit. Each yield is one
    decoded line including its trailing newline, with ``stream`` ``"out"`` or
    ``"err"``. A single terminal ``(None, "<exit_code>")`` yield reports the
    process return code and ends the iterator.

    Raises ``asyncio.TimeoutError`` if the run exceeds *timeout* (the child is
    killed first), matching the buffered ``_exec`` behaviour.
    """
    if cwd:
        Path(cwd).mkdir(parents=True, exist_ok=True)
    full_env = {**os.environ, **env} if env else None
    proc = await asyncio.create_subprocess_exec(
        *command,
        cwd=cwd,
        env=full_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    assert proc.stdout is not None and proc.stderr is not None

    async def _pump(stream: asyncio.StreamReader, name: str) -> AsyncIterator[tuple[str, str]]:
        while True:
            try:
                line = await stream.readline()
            except (OSError, ValueError):
                # Windows can raise ConnectionResetError/BrokenPipeError when
                # the child exits with data still in the pipe, and readline on
                # an already-closed stream raises ValueError. Either way the
                # stream is done: treat it as EOF rather than letting the
                # exception kill the pump and silently truncate the output.
                return
            if not line:
                return
            yield name, line.decode("utf-8", errors="replace")

    # Race one outstanding read per pipe; when one resolves, queue the next
    # read on that same pipe and hand the finished line out. This task
    # self-perpetuates until both pipes hit EOF, so it yields lines from both
    # streams interleaved by arrival rather than one-then-the other.
    async def _runner() -> None:
        gen_out = _pump(proc.stdout, "out")
        gen_err = _pump(proc.stderr, "err")
        task_out: asyncio.Task | None = asyncio.create_task(gen_out.__anext__())
        task_err: asyncio.Task | None = asyncio.create_task(gen_err.__anext__())
        while task_out is not None or task_err is not None:
            done, _ = await asyncio.wait(
                [t for t in (task_out, task_err) if t is not None],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in done:
                try:
                    stream, line = task.result()
                except StopAsyncIteration:
                    if task is task_out:
                        task_out = None
                    else:
                        task_err = None
                    continue
                await queue.put((stream, line))
                gen = gen_out if stream == "out" else gen_err
                if task is task_out:
                    task_out = asyncio.create_task(gen.__anext__())
                else:
                    task_err = asyncio.create_task(gen.__anext__())

    queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()
    runner = asyncio.create_task(_runner())
    timeout_task = asyncio.create_task(asyncio.sleep(timeout))
    # One persistent getter, re-armed after each line. Creating a fresh
    # ``queue.get()`` every iteration would leave the previous one pending,
    # and those orphans would silently swallow the next lines.
    get_task: asyncio.Task | None = asyncio.create_task(queue.get())
    try:
        while True:
            waiters = [t for t in (get_task, timeout_task, runner) if t is not None]
            done, _ = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            if timeout_task in done:
                proc.kill()
                await proc.wait()
                raise asyncio.TimeoutError
            if get_task is not None and get_task in done:
                yield get_task.result()
                get_task = None if runner.done() else asyncio.create_task(queue.get())
            if runner in done:
                # Both pipes hit EOF, so nothing more will be queued. Drain
                # whatever is left (the runner may have outrun the getter).
                if get_task is not None:
                    get_task.cancel()
                    await asyncio.gather(get_task, return_exceptions=True)
                    get_task = None
                while not queue.empty():
                    yield queue.get_nowait()
                # Surface a pipe-pump failure rather than reporting a
                # truncated run as if it had completed cleanly.
                runner.result()
                break
    finally:
        timeout_task.cancel()
        runner.cancel()
        if get_task is not None:
            get_task.cancel()
        await asyncio.gather(
            timeout_task, runner, *( [get_task] if get_task is not None else [] ),
            return_exceptions=True,
        )
        if proc.returncode is None:
            await proc.wait()

    yield None, str(proc.returncode if proc.returncode is not None else -1)


async def _exec(
    command: list[str], *, cwd: str | None, timeout: int, env: dict[str, str] | None = None
) -> tuple[int, str, str]:
    """Run an argv list as a subprocess and capture combined output."""
    out_parts: list[str] = []
    err_parts: list[str] = []
    exit_code = -1
    async for stream, chunk in _exec_iter(command, cwd=cwd, timeout=timeout, env=env):
        if stream is None:
            exit_code = int(chunk)
        elif stream == "out":
            out_parts.append(chunk)
        else:
            err_parts.append(chunk)
    return exit_code, "".join(out_parts), "".join(err_parts)


class ExecutionBackend(Protocol):
    """Runs an argv list and returns (exit_code, stdout, stderr).

    :class:`HostExecutionBackend` runs on the host; :class:`ContainerExecutionBackend`
    runs each tool inside an isolated, ephemeral container.
    """

    # Whether ToolExecutor should gate on host-PATH availability before running.
    checks_host_availability: bool

    async def run(
        self,
        command: list[str],
        *,
        cwd: str,
        timeout: int,
        network: str | None = None,
        env: dict[str, str] | None = None,
        image: str | None = None,
        needs_raw_socket: bool = False,
    ) -> tuple[int, str, str]:
        ...


class HostExecutionBackend:
    """Run tools as host subprocesses (no isolation — dev / trusted use)."""

    checks_host_availability = True

    async def run(
        self,
        command: list[str],
        *,
        cwd: str,
        timeout: int,
        network: str | None = None,
        env: dict[str, str] | None = None,
        image: str | None = None,
        needs_raw_socket: bool = False,
    ) -> tuple[int, str, str]:
        # Host execution can't enforce a docker network, a sandbox image, or
        # elevated capabilities; ``network``/``image``/``needs_raw_socket``
        # are honored only by the container backend. Proxy env (Tor) is
        # still forwarded.
        if network == "none":
            logger.warning("Host backend cannot air-gap; sandbox isolation needs the container backend")
        return await _exec(command, cwd=cwd, timeout=timeout, env=env)


class ContainerExecutionBackend:
    """Run each tool inside an isolated, ephemeral container (the PentAGI model).

    Per the NVIDIA AI Red Team sandboxing guidance, every run is:
      - ephemeral (``--rm``) and non-root (``-u``),
      - confined to the engagement workspace (bind-mounted at ``/work``),
      - dropped of all Linux capabilities (``--cap-drop ALL``),
      - resource-bounded (memory / cpus / pids),
      - attached to a restricted network whose egress is allowlisted
        (``--network``; create it out-of-band, default-deny + allow target/intel).

    Host workspace paths in the tool argv (e.g. the ``{output}`` file) are
    rewritten to their in-container ``/work/...`` location automatically.

    Configuration (env):
      ADA_TOOLBOX_IMAGE    container image with the toolset (default ada-toolbox:latest)
      ADA_TOOLBOX_NETWORK  docker network name (default ada-egress)
      ADA_TOOLBOX_MEMORY   memory limit (default 2g)
      ADA_TOOLBOX_CPUS     cpu limit (default 2)
      ADA_TOOLBOX_PIDS     pids limit (default 512)
      ADA_TOOLBOX_USER     uid:gid to run as (default 1000:1000)
      ADA_DOCKER_BIN       docker/podman binary (default docker)
    """

    checks_host_availability = False
    MOUNT = "/work"

    def __init__(
        self,
        *,
        image: str | None = None,
        network: str | None = None,
        memory: str | None = None,
        cpus: str | None = None,
        pids: int | None = None,
        user: str | None = None,
        docker_bin: str | None = None,
    ) -> None:
        self.image = image or os.environ.get("ADA_TOOLBOX_IMAGE", "ada-toolbox:latest")
        self.network = network or os.environ.get("ADA_TOOLBOX_NETWORK", "ada-egress")
        self.memory = memory or os.environ.get("ADA_TOOLBOX_MEMORY", "2g")
        self.cpus = cpus or os.environ.get("ADA_TOOLBOX_CPUS", "2")
        self.pids = pids or int(os.environ.get("ADA_TOOLBOX_PIDS", "512"))
        self.user = user or os.environ.get("ADA_TOOLBOX_USER", "1000:1000")
        self.docker_bin = docker_bin or os.environ.get("ADA_DOCKER_BIN", "docker")
        # When the operator itself runs in a container, bind-mount sources must
        # be HOST paths (the docker daemon resolves them on the host, not in the
        # calling container). These map the in-container workspace root to its
        # real host path so sibling toolbox containers mount the right directory.
        self.host_root = os.environ.get("ADA_HOST_WORKSPACE_ROOT")
        self.container_root = os.environ.get("ADA_CONTAINER_WORKSPACE_ROOT")

    def _host_mount_source(self, container_ws: str) -> str:
        """Translate an in-container workspace path to its host path for `-v`."""
        if not (self.host_root and self.container_root):
            return container_ws
        try:
            rel = Path(container_ws).resolve().relative_to(Path(self.container_root).resolve())
        except (ValueError, OSError):
            return container_ws
        return str(PurePosixPath(self.host_root) / PurePosixPath(*rel.parts))

    def _translate(self, arg: str, host_ws: str) -> str:
        """Rewrite a host workspace path to its in-container /work path."""
        try:
            ws = Path(host_ws).resolve()
            p = Path(arg)
            # Only translate args that are actually paths under the workspace.
            if not p.is_absolute():
                return arg
            rel = p.resolve().relative_to(ws)
        except (ValueError, OSError):
            return arg
        return str(PurePosixPath(self.MOUNT) / PurePosixPath(*rel.parts))

    # Tools that need raw-socket access (nmap SYN/OS-detect scans, masscan,
    # naabu's SYN mode) traditionally get CAP_NET_RAW via `setcap` on the
    # binary so they can run as the non-root sandbox user. That mechanism
    # doesn't work on this Docker Desktop / WSL2 host: exec-ing a binary with
    # a file capability xattr set is refused with EPERM — confirmed even for
    # UID 0 with zero --cap-drop/--security-opt restrictions, so it's the
    # capability xattr itself being rejected by WSL2's kernel/storage layer,
    # not a docker flag or permission problem. Netbox images strip the setcap
    # bit at build time (see toolbox.Dockerfile) for exactly this reason, and
    # these tools instead run as root with only NET_RAW/NET_ADMIN granted
    # back — still `--cap-drop ALL` first, so root's *effective* capability
    # set is exactly those two, not "all of root."
    RAW_SOCKET_CAPS = ["NET_RAW", "NET_ADMIN"]

    def build_docker_argv(
        self,
        command: list[str],
        cwd: str,
        *,
        network: str | None = None,
        env: dict[str, str] | None = None,
        image: str | None = None,
        needs_raw_socket: bool = False,
    ) -> list[str]:
        """Build the full ``docker run`` argv that wraps *command*.

        ``network`` overrides the default egress network — pass ``"none"`` for
        an air-gapped sandbox run, or the Tor network name to route via the
        ``tor-proxy`` sidecar. ``env`` injects per-run variables (e.g. the Tor
        ``SOCKS_PROXY``/``HTTP_PROXY`` the toolbox's proxychains reads).
        ``needs_raw_socket`` runs the tool as root with only NET_RAW/NET_ADMIN
        added back, instead of the default non-root user — see RAW_SOCKET_CAPS.
        """
        host_ws = str(Path(cwd).resolve())
        translated = [self._translate(tok, host_ws) for tok in command]
        mount_source = self._host_mount_source(host_ws)
        net = network or self.network
        env_args: list[str] = []
        for key, value in (env or {}).items():
            env_args += ["-e", f"{key}={value}"]
        cap_add_args: list[str] = []
        user = self.user
        if needs_raw_socket:
            user = "0:0"
            for cap in self.RAW_SOCKET_CAPS:
                cap_add_args += ["--cap-add", cap]
        argv = [
            self.docker_bin, "run", "--rm",
            "-v", f"{mount_source}:{self.MOUNT}",
            "-w", self.MOUNT,
            "--network", net,
            "--cap-drop", "ALL",
            *cap_add_args,
            "--security-opt", "no-new-privileges",
            "-u", user,
            "--memory", self.memory,
            "--cpus", self.cpus,
            "--pids-limit", str(self.pids),
            *env_args,
            image or self.image,
            *translated,
        ]
        return argv

    async def run(
        self,
        command: list[str],
        *,
        cwd: str,
        timeout: int,
        network: str | None = None,
        env: dict[str, str] | None = None,
        image: str | None = None,
        needs_raw_socket: bool = False,
    ) -> tuple[int, str, str]:
        docker_argv = self.build_docker_argv(
            command, cwd, network=network, env=env, image=image, needs_raw_socket=needs_raw_socket,
        )
        logger.info("container run: %s", " ".join(docker_argv))
        return await _exec(docker_argv, cwd=None, timeout=timeout)


# Tools that validate exploits run in the Metasploit-carrying vuln-sandbox;
# everything else flagged sandbox=True runs in the binary-analysis sandbox.
_VULN_SANDBOX_TOOLS = {"metasploit"}


def _sandbox_image(tool_name: str) -> str:
    """Pick the air-gapped image for a sandbox tool (env-overridable)."""
    if tool_name in _VULN_SANDBOX_TOOLS:
        return os.environ.get("ADA_VULN_SANDBOX_IMAGE", "ada-vuln-sandbox:latest")
    return os.environ.get("ADA_BINARY_SANDBOX_IMAGE", "ada-binary-sandbox:latest")


def default_backend() -> ExecutionBackend:
    """Pick the execution backend from the environment.

    ``ADA_EXECUTION_BACKEND=container`` selects the sandboxed container
    backend; anything else uses host execution.
    """
    if os.environ.get("ADA_EXECUTION_BACKEND", "host").lower() == "container":
        return ContainerExecutionBackend()
    return HostExecutionBackend()


# ── Executor ──────────────────────────────────────────────────────────


class ToolExecutor:
    """Builds and runs security-tool commands from the registry."""

    def __init__(
        self,
        workspace: str = ".",
        *,
        registry: ToolRegistry | None = None,
        backend: ExecutionBackend | None = None,
        timeout: int = _DEFAULT_TIMEOUT_S,
        scope: "Scope | None" = None,
        tor: bool = False,
    ) -> None:
        self.workspace = workspace
        self.registry = registry or ToolRegistry()
        self.backend = backend or default_backend()
        self.timeout = timeout
        self.scope = scope
        self.tor = tor

    @property
    def is_streamable(self) -> bool:
        """True when this executor's backend can emit live output lines."""
        return isinstance(self.backend, HostExecutionBackend)

    def _routing(
        self, tool: "SecurityTool", target: str
    ) -> tuple[str | None, dict[str, str], bool, str | None]:
        """Decide (docker network override, env, needs_tor, image) for a run.

        - Sandbox tools run air-gapped (``--network none``) in a dedicated
          sandbox image (binary-sandbox or vuln-sandbox).
        - Tor mode / ``.onion`` targets / ``requires_tor`` tools route through
          the Tor sidecar and require a passing verification gate first.
        """
        from ada.src.tools.scope import is_onion_address

        if getattr(tool, "sandbox", False):
            return "none", {}, False, _sandbox_image(tool.name)

        needs_tor = self.tor or getattr(tool, "requires_tor", False) or is_onion_address(target)
        if needs_tor:
            from ada.src.tor.verification import tor_http_proxy_url, tor_socks_url

            network = os.environ.get("ADA_TOR_NETWORK", "ada-tor")
            socks = tor_socks_url(remote_dns=False)
            http = tor_http_proxy_url()
            env = {
                "SOCKS_PROXY": socks,
                "socks_proxy": socks,
                "HTTP_PROXY": http,
                "http_proxy": http,
                "HTTPS_PROXY": http,
                "https_proxy": http,
            }
            return network, env, True, None

        return None, {}, False, None

    def _tor_wrap(self, argv: list[str]) -> list[str]:
        """Prefix a command with ``proxychains4`` so it tunnels through Tor.

        proxychains routes the tool's TCP + DNS through the SOCKS5 proxy, so
        even tools that don't honor ``HTTP_PROXY`` (nmap, etc.) stay anonymized.
        Disabled with ``ADA_TOR_PROXYCHAINS=0`` (then routing relies on the
        injected proxy env only). On the host backend the wrap is skipped if
        ``proxychains4`` isn't installed.
        """
        if os.environ.get("ADA_TOR_PROXYCHAINS", "1").lower() in ("0", "false", "no"):
            return argv
        if not argv:
            return argv
        # The container backend always carries proxychains4 (baked into the
        # toolbox image); only the host backend needs an availability check.
        host_backend = getattr(self.backend, "checks_host_availability", False)
        if host_backend and shutil.which("proxychains4") is None:
            logger.warning(
                "proxychains4 not on PATH — Tor routing falls back to proxy env only"
            )
            return argv
        conf = os.environ.get("ADA_PROXYCHAINS_CONF", "/etc/proxychains4.conf")
        return ["proxychains4", "-q", "-f", conf, *argv]

    @property
    def scratchpad(self) -> Path:
        return Path(self.workspace) / "scratchpad"

    def build_command(
        self,
        tool_name: str,
        target: str,
        *,
        command_name: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> tuple[list[str], str | None]:
        """Construct an argv list (and output-file path) for a tool run.

        Returns ``(argv, output_file)``. ``output_file`` is ``None`` for tools
        whose template has no ``{output}`` placeholder (e.g. sqlmap → stdout).
        Raises :class:`ToolExecutionError` if the tool/command/placeholder is
        unknown or unsatisfied.
        """
        tool = self.registry.get(tool_name)
        if tool is None:
            raise ToolExecutionError(
                f"Unknown tool {tool_name!r}. Known: {', '.join(sorted(self.registry.check_all()))}"
            )

        if command_name is None:
            command_name = next(iter(tool.commands), None)
        if command_name is None or command_name not in tool.commands:
            raise ToolExecutionError(
                f"Tool {tool_name!r} has no command {command_name!r}. "
                f"Available: {', '.join(tool.commands)}"
            )

        cmd = tool.commands[command_name]
        template = cmd.command_template

        mapping: dict[str, str] = {"target": target}
        output_file: str | None = None

        if "{output}" in template:
            ext = _FORMAT_EXT.get(cmd.output_format, "txt")
            self.scratchpad.mkdir(parents=True, exist_ok=True)
            output_file = str(self.scratchpad / f"{tool_name}_{command_name}_{int(time.time()*1000)}.{ext}")
            mapping["output"] = output_file

        extra = extra or {}
        for ph in ("wordlist", "rules"):
            if "{" + ph + "}" in template:
                val = extra.get(ph)
                if not val:
                    raise ToolExecutionError(
                        f"Tool {tool_name!r} command {command_name!r} requires '{ph}'. "
                        f"Pass it via extra={{'{ph}': ...}}."
                    )
                mapping[ph] = val

        # Split the *template* into tokens first, then substitute placeholders
        # per-token. This keeps real filesystem paths (which may contain
        # backslashes on Windows) out of shlex, which would otherwise treat
        # backslashes as escapes and corrupt the path.
        try:
            argv = [tok.format(**mapping) for tok in shlex.split(template, posix=True)]
        except KeyError as exc:  # an unfilled placeholder
            raise ToolExecutionError(
                f"Unfilled placeholder {exc} in template for {tool_name}/{command_name}"
            ) from exc

        return argv, output_file

    async def _preflight(
        self, tool_name: str, target: str, *, command_name: str | None, extra: dict[str, str] | None
    ) -> tuple[ExecuteResult | None, "SecurityTool | None", list[str], str | None, str | None, dict[str, str], str | None]:
        """Scope/availability/command/routing checks shared by both run paths.

        Returns ``(failure, tool, argv, output_file, network, env, image)``:
        ``failure`` is a terminal :class:`ExecuteResult` when the run must be
        refused, else ``None`` and the remaining values describe a run that is
        cleared to execute.
        """
        # Scope/authorization gate — refuse out-of-scope targets before running.
        if self.scope is not None and not self.scope.is_in_scope(target):
            return ExecuteResult(
                tool=tool_name, command=[], exit_code=-1,
                error=(
                    f"Target {target!r} is OUT OF SCOPE for this engagement "
                    f"({self.scope.describe()}). Refusing to run {tool_name}."
                )
            ), None, [], None, None, {}, None

        tool: SecurityTool | None = self.registry.get(tool_name)
        if tool is None:
            return ExecuteResult(
                tool=tool_name, command=[], exit_code=-1,
                error=f"Unknown tool {tool_name!r}",
            ), None, [], None, None, {}, None
        # Host-PATH availability only matters for host execution; container
        # backends carry their own toolset.
        if getattr(self.backend, "checks_host_availability", True) and not tool.is_available:
            return ExecuteResult(
                tool=tool_name, command=[], exit_code=-1,
                error=f"Tool {tool_name!r} (binary {tool.binary!r}) is not installed on PATH.",
            ), None, [], None, None, {}, None

        try:
            argv, output_file = self.build_command(
                tool_name, target, command_name=command_name, extra=extra
            )
        except ToolExecutionError as exc:
            return (
                ExecuteResult(tool=tool_name, command=[], exit_code=-1, error=str(exc)),
                None, [], None, None, {}, None,
            )

        # Decide network isolation / Tor routing / sandbox image for this run.
        network, env, needs_tor, image = self._routing(tool, target)

        # P4 — anonymity is verified, not assumed. Block before any Tor call.
        if needs_tor:
            from ada.src.tor.verification import TorVerificationError, TorVerificationGate

            try:
                await TorVerificationGate().assert_anonymous()
            except TorVerificationError as exc:
                return ExecuteResult(
                    tool=tool_name, command=argv, exit_code=-1,
                    error=f"Tor anonymity NOT verified — refusing to run {tool_name}: {exc}",
                ), None, [], None, None, {}, None
            # Transparently tunnel the CLI tool through Tor (DNS included).
            argv = self._tor_wrap(argv)

        return None, tool, argv, output_file, network, env, image

    async def run(
        self,
        tool_name: str,
        target: str,
        *,
        command_name: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> ExecuteResult:
        """Build and execute a tool, returning a structured result."""
        failure, tool, argv, output_file, network, env, image = await self._preflight(
            tool_name, target, command_name=command_name, extra=extra
        )
        if failure is not None:
            return failure
        assert tool is not None

        start = time.time()
        try:
            exit_code, stdout, stderr = await self.backend.run(
                argv, cwd=self.workspace, timeout=self.timeout,
                network=network, env=env, image=image,
                needs_raw_socket=tool.needs_raw_socket,
            )
        except asyncio.TimeoutError:
            return ExecuteResult(
                tool=tool_name, command=argv, exit_code=-1,
                duration_ms=int((time.time() - start) * 1000),
                error=f"Timed out after {self.timeout}s",
            )
        except FileNotFoundError:
            return ExecuteResult(
                tool=tool_name, command=argv, exit_code=-1,
                error=f"Binary {tool.binary!r} not found when executing.",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return ExecuteResult(
                tool=tool_name, command=argv, exit_code=-1, error=str(exc)
            )

        # Drop the output_file reference if the tool never produced it.
        if output_file and not Path(output_file).exists():
            logger.debug("Tool %s produced no output file at %s", tool_name, output_file)

        return ExecuteResult(
            tool=tool_name,
            command=argv,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            output_file=output_file,
            duration_ms=int((time.time() - start) * 1000),
        )

    async def run_streaming(
        self,
        tool_name: str,
        target: str,
        *,
        command_name: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> AsyncIterator[tuple[str, str]]:
        """Like :meth:`run`, but yield ``(stream, chunk)`` as output arrives.

        ``stream`` is ``"out"``/``"err"`` for a line of tool output, or
        ``"end"`` for the terminal event whose ``chunk`` is a JSON object with
        the same fields as :class:`ExecuteResult` (minus ``stdout``/``stderr``,
        which the caller has already received line by line). A refusal or
        failure yields a single ``("end", ...)`` carrying ``error``.

        Only the host backend streams. The container backend's ``docker run``
        argv has its output drained by ``docker run`` itself, so a live tail
        would require a separate ``docker logs -f`` follow against a named
        container; rather than fake liveness, that path runs buffered and
        emits its output as one ``end`` event with ``streamed: false``.
        """
        failure, tool, argv, output_file, network, env, image = await self._preflight(
            tool_name, target, command_name=command_name, extra=extra
        )
        if failure is not None:
            yield "end", json.dumps({
                "tool": failure.tool, "command": failure.command,
                "exit_code": failure.exit_code, "error": failure.error,
                "output_file": None, "duration_ms": failure.duration_ms,
            })
            return
        assert tool is not None

        start = time.time()
        exit_code = -1
        try:
            if isinstance(self.backend, HostExecutionBackend):
                async for stream, chunk in _exec_iter(
                    argv, cwd=self.workspace, timeout=self.timeout, env=env or None
                ):
                    if stream is None:
                        exit_code = int(chunk)
                    else:
                        yield stream, chunk
            else:
                # Buffered fallback (see docstring): no live lines available.
                exit_code, out_text, err_text = await self.backend.run(
                    argv, cwd=self.workspace, timeout=self.timeout,
                    network=network, env=env, image=image,
                    needs_raw_socket=tool.needs_raw_socket,
                )
                if out_text:
                    yield "out", out_text
                if err_text:
                    yield "err", err_text
        except asyncio.TimeoutError:
            yield "end", json.dumps({
                "tool": tool_name, "command": argv, "exit_code": -1,
                "output_file": None, "duration_ms": int((time.time() - start) * 1000),
                "error": f"Timed out after {self.timeout}s",
            })
            return
        except FileNotFoundError:
            yield "end", json.dumps({
                "tool": tool_name, "command": argv, "exit_code": -1,
                "output_file": None, "duration_ms": int((time.time() - start) * 1000),
                "error": f"Binary {tool.binary!r} not found when executing.",
            })
            return
        except Exception as exc:  # pragma: no cover - defensive
            yield "end", json.dumps({
                "tool": tool_name, "command": argv, "exit_code": -1,
                "output_file": None, "duration_ms": int((time.time() - start) * 1000),
                "error": str(exc),
            })
            return

        if output_file and not Path(output_file).exists():
            logger.debug("Tool %s produced no output file at %s", tool_name, output_file)

        yield "end", json.dumps({
            "tool": tool_name,
            "command": argv,
            "exit_code": exit_code,
            "output_file": output_file,
            "duration_ms": int((time.time() - start) * 1000),
            "streamed": isinstance(self.backend, HostExecutionBackend),
        })

