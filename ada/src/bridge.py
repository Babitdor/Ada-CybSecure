"""Headless controller behind the Rust `nova-secure` TUI (crates/ada-cli).

The Rust binary owns the screen; this process owns everything else (engagements,
the operator, agents, pipeline, reports). They talk over JSON lines on stdio:

Rust → Python (one object per line on stdin):
    {"op": "input", "text": "..."}                    typed line or slash command
    {"op": "decision", "id": 3, "approved": true}     answer to an "approval" event
    {"op": "list_models", "provider", "base_url", "api_key"}   onboarding: fetch models
    {"op": "save_config", "provider", "base_url", "api_key", "model"}  onboarding: finish
    {"op": "onboard_cancel"}                           onboarding: skip
    {"op": "interrupt"}                                stop the running turn (Esc)

Python → Rust (one object per line on the *original* stdout; field ``ev``):
    line        {style, text}          system/status line; style ∈ info|dim|ok|warn|err|cmd|title
    user        {text}                 echo of an accepted chat message
    busy        {on}                   a turn/worker started (true) or finished (false)
    token       {text}                 streamed assistant text
    turn_end    {}                     the assistant message is finished
    tool_start  {tool, input, id}      id: the tool run, so parallel calls don't cross
    tool_output {text, id?}            no id: live output of the latest running tool
    tool_end    {tool, ok, id}             ok=false when the tool reported "[error] …"
    approval    {id, actions:[{name, description, args}]}   HITL gate; answer with "decision"
    status      {text}                 statusbar text
    graph       {hosts:[[host, os, ports]], findings:[[sev, title, host, cve]]}
    drawer      {tab}                  open the monitor drawer (tasks|assets|findings)
    commands    {commands:[{name, args, desc}], completions:{cmd: [values]}}   slash popup
    clear       {}                     wipe the transcript (/clear)
    models      {models, current}      open the model picker
    onboarding  {providers, current}   open the provider onboarding wizard
    onboard_models {models, error}     answer to "list_models"
    onboarded   {}                     close the wizard
    quit        {}

An empty ``api_key`` in onboarding means "keep the saved key" when the
provider is unchanged. The key itself is never sent back to the UI.

fd 1 is re-pointed at stderr at startup so a stray ``print`` from any library can
never corrupt the protocol; the Rust side sends stderr to ``~/.ada/tui.log``.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import os
import sys
import threading
from typing import Any, Callable

import httpx
from langgraph.checkpoint.memory import InMemorySaver

from ada.src import providers
from ada.src.dotenv import get_secret, load_dotenv, update_dotenv
from ada.src.engagement import EngagementManager
from ada.src.operator import create_operator, resume_operator, stream_operator
from ada.src.tools.scope import Scope

# The one command table: /help, the TUI's slash popup ("commands" event) and
# "did you mean" all read it. (group, name, args, description)
COMMANDS: list[tuple[str, str, str, str]] = [
    ("Engagement", "/new", "<name> [scope…]", "create or open an engagement (scope = domains / CIDRs)"),
    ("Engagement", "/open", "[name]", "open an engagement (no name: list them)"),
    ("Engagement", "/workspaces", "", "list engagements"),
    ("Engagement", "/scope", "[add <x> | all]", "show or extend the scope"),
    ("Engagement", "/status", "", "engagement, model, backend and graph at a glance"),
    ("Run", "/agent", "[name] [target]", "run one specialist agent (no args: list them)"),
    ("Run", "/pipeline", "<url> <repo>", "full 5-phase web-pentest pipeline"),
    ("Run", "/import", "<path>", "import a scan file into the attack graph"),
    ("Run", "/report", "[type]", "write a report: technical | executive | scorecard"),
    ("Run", "/stop", "", "stop the running turn (same as Esc)"),
    ("Monitor", "/monitor", "", "open the monitor drawer"),
    ("Monitor", "/assets", "", "monitor drawer: discovered hosts"),
    ("Monitor", "/findings", "", "monitor drawer: vulnerabilities"),
    ("Monitor", "/tools", "", "tool, intel and cache health report"),
    ("Tor", "/circuit", "", "verify Tor and rotate the circuit"),
    ("Tor", "/vnc", "", "open the interactive Tor Browser (noVNC)"),
    ("Session", "/model", "[name]", "switch model for this session"),
    ("Session", "/setup", "", "choose provider, endpoint, key and default model"),
    ("Session", "/clear", "", "clear the screen and start a fresh conversation"),
    ("Session", "/help", "[command]", "all commands, or details for one"),
    ("Session", "/quit", "", "exit Nova-Secure"),
]
ALIASES = {"/exit": "/quit", "/q": "/quit", "/?": "/help", "/h": "/help", "/tasks": "/monitor",
           "/ls": "/workspaces", "/cancel": "/stop"}
REPORT_TYPES = ("technical", "executive", "scorecard")


def help_text(cmd: str | None = None) -> str:
    if cmd:
        name = cmd if cmd.startswith("/") else "/" + cmd
        name = ALIASES.get(name, name)
        for _, n, args, desc in COMMANDS:
            if n == name:
                aka = [a for a, t in ALIASES.items() if t == n]
                out = [f"{n} {args}".rstrip(), f"  {desc}"]
                if aka:
                    out.append(f"  aliases: {', '.join(aka)}")
                return "\n".join(out)
        return f"No command {name}. /help lists them."
    lines, group = [], None
    for g, n, args, desc in COMMANDS:
        if g != group:
            lines.append(g if group is None else f"\n{g}")
            group = g
        lines.append(f"  {(n + ' ' + args).rstrip():<26} {desc}")
    lines.append("\nOr just type a goal, e.g.  Analyze scanme.nmap.org    (Esc stops a running turn)")
    return "\n".join(lines)


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

Emit = Callable[..., None]


class Session:
    """All workstation state and behaviour, independent of any UI."""

    def __init__(self, emit: Emit, onboard: bool = False) -> None:
        self._emit = emit
        self._onboard = onboard
        self._greeted = False
        self.manager = EngagementManager()
        self.engagement = None
        self.operator = None
        self.transport = "CLEARNET"
        self.checkpointer = InMemorySaver()
        self.pipeline_checkpointer = None  # lazily created on first /pipeline run
        self._approvals: dict[int, asyncio.Future] = {}
        self._next_id = 0
        self._tasks: set[asyncio.Task] = set()
        self._turn: asyncio.Task | None = None  # the agent turn in flight, if any

    # ── output helpers ───────────────────────────────────────────────
    def emit(self, ev: str, **data: Any) -> None:
        self._emit(ev, **data)

    def say(self, text: str, style: str = "info") -> None:
        self.emit("line", style=style, text=text)

    def start(self) -> None:
        if self._onboard or not providers.is_configured():
            self.open_onboarding()
        else:
            self.greet()

    def greet(self) -> None:
        if self._greeted:
            return
        self._greeted = True
        self.say("Nova-Secure", "title")
        self.say("Type / for commands · /help for the full list · Esc stops a running turn", "dim")
        existing = self.manager.list()
        if existing:
            self.say(f"Engagements: {', '.join(existing)}  —  /open <name>")
        else:
            self.say("No engagements yet — create one with /new <name> <scope>")
        self.refresh()

    # ── inbound ──────────────────────────────────────────────────────
    def handle(self, msg: dict) -> None:
        op = msg.get("op")
        if op == "input":
            self.submit(str(msg.get("text", "")))
        elif op == "decision":
            fut = self._approvals.pop(msg.get("id"), None)
            if fut is not None and not fut.done():
                fut.set_result(bool(msg.get("approved")))
        elif op == "list_models":
            self.spawn(self._onboard_models(msg))
        elif op == "save_config":
            self.save_config(msg)
        elif op == "interrupt":
            self.stop()
        elif op == "onboard_cancel":
            self.emit("onboarded")
            if not providers.is_configured():
                self.say("No LLM provider configured — chat won't work until you run /setup.", "warn")
            self.greet()
            self.refresh()

    def submit(self, text: str) -> None:
        text = text.strip()
        if not text:
            return
        if text.startswith("/"):
            self.slash(text)
        elif self.engagement is None:
            self.say("Open an engagement first: /new <name> <scope> or /open <name>", "warn")
        elif self.turn_running():
            self.say("Nova is still working — wait, or press Esc to stop it.", "warn")
        else:
            self.emit("user", text=text)
            self.spawn(self._run_turn(text), turn=True)

    def turn_running(self) -> bool:
        return self._turn is not None and not self._turn.done()

    def spawn(self, coro, turn: bool = False) -> None:
        """Run a long command concurrently so approvals can arrive meanwhile.

        ``turn`` marks an agent turn: only one runs at a time (they share a thread).
        """
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        if turn:
            self._turn = task

    def stop(self) -> None:
        """Cancel everything in flight (Esc / /stop). Pending approvals count as rejected."""
        live = [t for t in self._tasks if not t.done()]
        if not live:
            self.say("Nothing is running.", "dim")
            return
        for fut in self._approvals.values():
            fut.cancel()
        self._approvals.clear()
        for task in live:
            task.cancel()
        # ponytail: tools already handed to a thread/subprocess finish on their own;
        # killing them needs a cancel hook in ToolExecutor.
        self.say("■ Stopped. A tool already launched may still finish in the background.", "warn")

    def _task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            self.say(error_text(task.exception()), "err")

    def slash(self, text: str) -> None:
        parts = text.split()
        cmd, args = ALIASES.get(parts[0].lower(), parts[0].lower()), parts[1:]
        needs_engagement = {"/scope", "/report", "/pipeline", "/monitor", "/assets", "/findings", "/import"}
        if cmd in needs_engagement and self.engagement is None:
            self.say(f"{cmd} needs an engagement — /new <name> <scope> or /open <name>", "warn")
            return
        if cmd in {"/agent", "/pipeline", "/import"} and args and self.turn_running():
            self.say("Nova is still working — wait, or press Esc to stop it.", "warn")
            return
        if cmd == "/quit":
            self.emit("quit")
        elif cmd == "/help":
            self.say(help_text(args[0] if args else None))
        elif cmd == "/workspaces" or (cmd == "/open" and not args):
            self._list_engagements()
        elif cmd == "/new":
            if not args:
                self.say("Usage: /new <name> [scope domains/cidrs…]", "warn")
                return
            scope = Scope()
            for item in args[1:]:
                scope_add(scope, item)
            self.engagement = self.manager.create(args[0], scope=scope)
            self.operator = None
            self.say(f"Created/opened engagement {args[0]} — {scope.describe()}", "ok")
            self.refresh()
        elif cmd == "/open":
            try:
                self.engagement = self.manager.open(args[0])
            except KeyError as exc:
                self.say(str(exc).strip("'\""), "err")
                return
            self.operator = None
            self.say(f"Opened {args[0]} — {self.engagement.scope.describe()}", "ok")
            self.refresh()
        elif cmd == "/scope":
            self._slash_scope(args)
        elif cmd == "/status":
            self.say(self.status_text())
        elif cmd == "/import":
            if not args:
                self.say("Usage: /import <path>", "warn")
                return
            self.say(f"> import {args[0]}", "cmd")
            self.spawn(self._run_turn(
                f"Import the scan file at {args[0]} using import_scan, then summarize."), turn=True)
        elif cmd == "/report":
            kind = args[0].lower() if args else "technical"
            if kind not in REPORT_TYPES:
                self.say(f"Unknown report type {kind!r} — use one of: {', '.join(REPORT_TYPES)}", "warn")
                return
            self.spawn(self._generate_report(kind))
        elif cmd == "/agent":
            self._slash_agent(args)
        elif cmd == "/stop":
            self.stop()
        elif cmd == "/clear":
            if self.turn_running():
                self.say("Nova is still working — press Esc to stop it first.", "warn")
                return
            self.checkpointer = InMemorySaver()
            self.operator = None
            self.emit("clear")
            where = f"engagement {self.engagement.name}" if self.engagement else "no engagement open"
            self.say(f"New conversation · {where}", "dim")
            self.refresh()
        elif cmd == "/tools":
            self.spawn(self._run_tools())
        elif cmd in ("/monitor", "/assets", "/findings"):
            self.refresh()
            self.emit("drawer", tab="tasks" if cmd == "/monitor" else cmd[1:])
        elif cmd == "/pipeline":
            if len(args) < 2:
                self.say("Usage: /pipeline <url> <repo>", "warn")
                return
            self.say(f"> pipeline {args[0]} {args[1]}", "cmd")
            self.spawn(self._run_pipeline(args[0], args[1]), turn=True)
        elif cmd == "/circuit":
            self.spawn(self._circuit())
        elif cmd == "/vnc":
            import webbrowser

            url = "http://localhost:6080"
            webbrowser.open(url)
            self.say(f"Opening Tor Browser (noVNC) at {url} — start it with: "
                     "docker compose -f infra/compose.yml --profile tor-browser up -d", "cmd")
        elif cmd == "/model":
            self.spawn(self._slash_model(args))
        elif cmd == "/setup":
            self.open_onboarding()
        else:
            names = [c[1] for c in COMMANDS] + list(ALIASES)
            close = difflib.get_close_matches(cmd, names, n=1, cutoff=0.6)
            hint = f" Did you mean {ALIASES.get(close[0], close[0])}?" if close else ""
            self.say(f"Unknown command {cmd}.{hint}  /help lists them.", "err")

    def _list_engagements(self) -> None:
        names = self.manager.list()
        if not names:
            self.say("No engagements yet — /new <name> <scope>", "dim")
            return
        current = self.engagement.name if self.engagement else None
        rows = [f"  {'●' if n == current else ' '} {n}" for n in names]
        self.say("Engagements  (/open <name>)\n" + "\n".join(rows))

    def status_text(self) -> str:
        cfg = providers.current()
        rows = []
        if self.engagement is None:
            rows.append(("engagement", "none — /new <name> <scope>"))
        else:
            stats = self.engagement.load_graph().stats
            rows += [("engagement", self.engagement.name),
                     ("scope", self.engagement.scope.describe()),
                     ("graph", f"{stats['hosts']} hosts · {stats['vulnerabilities']} vulns"),
                     ("workspace", str(self.engagement.workspace))]
        rows += [("model", f"{cfg['provider']} · {cfg['model'] or '(none)'}  @ {cfg['base_url']}"),
                 ("backend", os.environ.get("ADA_EXECUTION_BACKEND", "host")),
                 ("transport", self.transport),
                 ("state", "working" if self.turn_running() else "idle")]
        return "Status\n" + "\n".join(f"  {k:<11} {v}" for k, v in rows)

    def _slash_scope(self, args: list[str]) -> None:
        scope = self.engagement.scope
        if not args:
            self.say(scope.describe())
        elif args[0] == "all":
            scope.allow_all = True
            self.engagement.save()
            self.operator = None
            self.say("Scope enforcement DISABLED for this engagement.", "err")
        elif args[0] == "add" and len(args) > 1:
            for item in args[1:]:
                scope_add(scope, item)
            self.engagement.save()
            self.operator = None
            self.say(scope.describe())
        else:
            self.say("Usage: /scope | /scope add <domain|cidr> | /scope all", "warn")

    def _slash_agent(self, args: list[str]) -> None:
        if not args or args[0] == "--list":
            self.say(list_agents_text())
            return
        if self.engagement is None:
            self.say("Open an engagement first.", "warn")
            return
        if len(args) < 2:
            self.say("Usage: /agent <name> <target>", "warn")
            return
        self.say(f"> agent {args[0]} {args[1]}", "cmd")
        self.spawn(self._run_agent(args[0], args[1]), turn=True)

    # ── model ────────────────────────────────────────────────────────
    async def _slash_model(self, args: list[str]) -> None:
        if args:
            self.set_model(args[0])
            return
        cfg = providers.current()
        try:
            models = await asyncio.to_thread(
                providers.list_models, cfg["provider"], cfg["base_url"],
                os.environ.get("ADA_LLM_API_KEY"))
        except Exception as exc:
            self.say(f"Could not list {cfg['provider']} models: {_short_error(exc)} — "
                     "use /model <name> or /setup", "warn")
            return
        if not models:
            self.say(f"{cfg['provider']} reported no models — use /model <name> or /setup", "warn")
            return
        self.emit("models", models=models, current=cfg["model"])

    def set_model(self, name: str) -> None:
        """Runtime-only switch: the operator is rebuilt next turn; .env is never written."""
        os.environ["ADA_LLM_MODEL"] = name
        self.operator = None
        self.refresh()
        self.say(f"→ model: {name} (loaded for this session; default unchanged)", "cmd")

    # ── onboarding ───────────────────────────────────────────────────
    def open_onboarding(self) -> None:
        self.emit("onboarding", providers=providers.provider_list(), current=providers.current())

    def _key_for(self, msg: dict) -> str | None:
        """The typed key, else the saved one if the provider is unchanged."""
        if msg.get("api_key"):
            return str(msg["api_key"])
        if msg.get("provider") == providers.current()["provider"] and os.environ.get("ADA_LLM_API_KEY"):
            return os.environ["ADA_LLM_API_KEY"]
        return get_secret("ADA_LLM_API_KEY", str(msg.get("provider") or ""))

    async def _onboard_models(self, msg: dict) -> None:
        pid = msg.get("provider")
        if pid not in providers.PROVIDERS:
            self.emit("onboard_models", models=[], error=f"unknown provider {pid!r}")
            return
        try:
            models = await asyncio.to_thread(
                providers.list_models, pid, str(msg.get("base_url") or ""), self._key_for(msg))
            self.emit("onboard_models", models=models, error="" if models else "no models listed")
        except Exception as exc:
            self.emit("onboard_models", models=[], error=_short_error(exc))

    def save_config(self, msg: dict) -> None:
        pid = msg.get("provider")
        p = providers.PROVIDERS.get(pid)
        model = str(msg.get("model") or "").strip()
        base_url = str(msg.get("base_url") or "").strip() or (p.base_url if p else "")
        if p is None or not model or not base_url:
            self.emit("onboard_models", models=[], error="provider, base URL and model are required")
            return
        key = self._key_for(msg) if p.needs_key or p.id == "custom" else None
        plaintext = update_dotenv({
            "ADA_LLM_PROVIDER": p.id,
            "ADA_LLM_MODEL": model,
            # Only persist a base URL that differs from the provider default.
            "ADA_LLM_BASE_URL": None if base_url == p.base_url else base_url,
            "ADA_LLM_API_KEY": key,
        })
        self.operator = None
        self.emit("onboarded")
        self.say(f"Saved {p.label} · {model} to .env"
                 + (" · API key in the OS keychain" if key and not plaintext else ""), "ok")
        if plaintext:
            self.say("No OS keychain available — the API key was written to .env in plaintext "
                     "(owner-only). Keep that file out of version control.", "warn")
        if p.needs_key and not key:
            self.say(f"{p.label} needs an API key — run /setup to add one.", "warn")
        self.greet()
        self.refresh()

    # ── workers ──────────────────────────────────────────────────────
    async def _generate_report(self, report_type: str) -> None:
        from ada.src.services.reporting import generate_report

        self.say(f"generating {report_type} report…", "dim")
        try:
            out = await asyncio.to_thread(
                generate_report, self.engagement, report_type=report_type, fmt="md")
            self.say(f"Report written: {out}", "ok")
        except Exception as exc:
            self.say(f"Report failed: {exc}", "err")

    async def _circuit(self) -> None:
        from ada.src.tor.circuit_manager import CircuitManager

        self.say("verifying Tor + rotating circuit…", "dim")
        mgr = CircuitManager()
        try:
            rotated = await mgr.new_circuit()
            status = await mgr.status()
            self.transport = "TOR" if status.active else "CLEARNET"
            self.say(status.describe() + ("  (circuit rotated)" if rotated else ""), "ok")
        except Exception as exc:
            self.transport = "CLEARNET"
            self.say(f"Tor not verified: {exc}", "err")
        self.refresh()

    async def _run_tools(self) -> None:
        from ada.src.services.tool_health import tool_doctor_report

        self.say("checking tools…", "dim")
        self.say(await asyncio.to_thread(tool_doctor_report))

    async def _run_turn(self, text: str) -> None:
        if self.operator is None:
            self.say("building operator…", "dim")
            self.operator = await create_operator(self.engagement, checkpointer=self.checkpointer)
        operator, engagement = self.operator, self.engagement

        def resume(decisions: list[dict]):
            return resume_operator(operator, engagement.name, decisions, engagement=engagement)

        await self.drive(stream_operator(
            operator, text, thread_id=engagement.name, engagement=engagement), resume)

    async def _run_agent(self, name: str, target: str) -> None:
        from ada.src.standalone import (create_standalone_agent, resume_standalone_agent,
                                        stream_standalone_agent)
        from ada.src.types.agents import get_any_agent_definition

        if get_any_agent_definition(name) is None:
            self.say(f"Unknown agent '{name}'. /agent --list to see options.", "err")
            return
        self.say("building agent…", "dim")
        agent = await create_standalone_agent(
            name, target, self.engagement.workspace,
            scope=self.engagement.scope, checkpointer=self.checkpointer)
        thread_id = f"{self.engagement.name}:agent:{name}"

        def resume(decisions: list[dict]):
            return resume_standalone_agent(agent, thread_id, decisions)

        await self.drive(stream_standalone_agent(agent, name, target, thread_id=thread_id), resume)

    async def drive(self, stream, resume_fn=None) -> None:
        """Forward an :func:`astream_agent_turn`-shaped stream, handling the HITL gate."""
        self.emit("busy", on=True)
        try:
            async for ev in stream:
                kind = ev.get("kind")
                if kind == "token":
                    self.emit("token", text=ev["text"])
                elif kind == "tool_start":
                    self.emit("tool_start", tool=ev["tool"], input=brief_input(ev.get("input")),
                              id=str(ev.get("id") or ""))
                elif kind == "tool_output":
                    if ev.get("text"):
                        self.emit("tool_output", text=ev["text"].rstrip("\n"))
                elif kind == "tool_end":
                    out = str(ev.get("output") or "").strip()
                    tid = str(ev.get("id") or "")
                    if out:  # the result summary, under any streamed lines
                        self.emit("tool_output", text=out, id=tid)
                    self.emit("tool_end", tool=ev.get("tool", "?"), ok=not out.startswith("[error]"), id=tid)
                elif kind == "error":
                    self.emit("tool_end", tool="", ok=False)
                    self.say(error_text(ev["error"]), "err")
                elif kind == "approval_required":
                    decisions = await self.approve(ev["request"])
                    self.say("approved" if decisions[0]["type"] == "approve" else "rejected", "warn")
                    if resume_fn is not None:
                        await self.drive(resume_fn(decisions), resume_fn)
                    return
                elif kind == "message":
                    self.emit("turn_end")
        finally:
            self.emit("busy", on=False)
            self.refresh()

    async def approve(self, request: dict) -> list[dict]:
        """Ask the UI to approve a HITLRequest batch; approve-all / reject-all."""
        actions = [
            {"name": ar.get("name", "?"), "description": ar.get("description", ""),
             "args": ar.get("args", {})}
            for ar in request.get("action_requests", [])
        ]
        self._next_id += 1
        fut = asyncio.get_running_loop().create_future()
        self._approvals[self._next_id] = fut
        # default=str keeps non-JSON args (paths, sets) printable in the modal.
        self.emit("approval", id=self._next_id,
                  actions=json.loads(json.dumps(actions, default=str)))
        decision = "approve" if await fut else "reject"
        return [{"type": decision} for _ in range(len(actions) or 1)]

    async def _run_pipeline(self, url: str, repo: str) -> None:
        from ada.src.pipeline import resume_pipeline, run_pipeline

        if self.pipeline_checkpointer is None:
            self.pipeline_checkpointer = InMemorySaver()
        thread_id = f"{self.engagement.name}:pipeline"
        self.say(f"starting pipeline against {url}…", "dim")
        gen = await run_pipeline(web_url=url, repo_path=repo, stream=True,
                                 thread_id=thread_id, checkpointer_param=self.pipeline_checkpointer)
        self.emit("busy", on=True)
        try:
            # Raw LangGraph astream() chunks: {node_name: partial PipelineState}.
            async for chunk in gen:
                if not isinstance(chunk, dict):
                    continue
                for node, partial in chunk.items():
                    if not isinstance(partial, dict):
                        continue
                    if partial.get("current_phase"):
                        self.say(f"phase: {partial['current_phase']} ({node})", "cmd")
                    if partial.get("error"):
                        self.say(f"pipeline error: {partial['error']}", "err")
                    if partial.get("interrupted") and partial.get("interrupt_request"):
                        decisions = await self.approve(partial["interrupt_request"])
                        decision = "approved" if decisions[0]["type"] == "approve" else "rejected"
                        self.say(f"pipeline {decision}", "warn")
                        result = await resume_pipeline(
                            thread_id, decision=decision,
                            checkpointer_param=self.pipeline_checkpointer)
                        if result.get("status") == "completed":
                            self.say("pipeline complete", "ok")
                        return
                    if partial.get("status") == "completed":
                        self.say("pipeline complete", "ok")
        finally:
            self.emit("busy", on=False)
            self.refresh()

    # ── state push ───────────────────────────────────────────────────
    def refresh(self) -> None:
        """Push statusbar text, the Assets/Findings snapshot and slash completions."""
        self.emit_commands()
        cfg = providers.current()
        model = f"{cfg['provider']}/{cfg['model']}" if providers.is_configured() else "no provider (/setup)"
        if self.engagement is None:
            self.emit("status", text=f"no engagement — /new <name> <scope> · model: {model}")
            self.emit("graph", hosts=[], findings=[])
            return
        graph = self.engagement.load_graph()
        self.emit("status", text=(
            f"{self.engagement.name} · {graph.stats['hosts']}H "
            f"{graph.stats['vulnerabilities']}V · {model} · {self.transport}"))
        hosts = [[h.hostname or h.address, h.os or "?", ",".join(str(p) for p in h.open_ports[:12])]
                 for h in list(graph.hosts.values())[:200]]
        vulns = sorted(graph.vulnerabilities.values(), key=lambda v: SEV_ORDER.get(v.severity, 5))
        findings = [[v.severity.upper(), (v.title or "")[:60], v.host or "", v.cve or ""]
                    for v in vulns[:200]]
        self.emit("graph", hosts=hosts, findings=findings)


    def emit_commands(self) -> None:
        from ada.src.types.standalone_agents import STANDALONE_AGENTS

        self.emit("commands",
                  commands=[{"name": n, "args": a, "desc": d} for _, n, a, d in COMMANDS],
                  completions={"/open": self.manager.list(), "/report": list(REPORT_TYPES),
                               "/agent": [f"{n} " for n in sorted(STANDALONE_AGENTS)],
                               # A trailing space means "needs more input": the popup
                               # fills it in instead of running it.
                               "/scope": ["add ", "all"],
                               "/help": [c[1] for c in COMMANDS]})


def scope_add(scope: Scope, item: str) -> None:
    if "/" in item or item.replace(".", "").isdigit():
        scope.cidrs.append(item)
    else:
        scope.domains.add(item.lower().lstrip("."))


def list_agents_text() -> str:
    from ada.src.types.agents import AGENTS
    from ada.src.types.standalone_agents import STANDALONE_AGENTS

    lines = ["Specialist agents (use: /agent <name> <target>)"]
    for name, defn in STANDALONE_AGENTS.items():
        lines.append(f"  {name:<24} {defn.display_name}")
    lines.append("\nPipeline-phase agents (run via /pipeline, not directly):")
    lines.append("  " + ", ".join(AGENTS))
    return "\n".join(lines)


def brief_input(value: object, limit: int = 100) -> str:
    """One-line tool input for the transcript: dict values joined, not a repr."""
    if isinstance(value, dict):
        value = " ".join(str(v) for v in value.values() if v not in (None, ""))
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


_MODEL_GONE = ("status code: 404", "status code: 410", "model_not_found", "not found for model",
               "was retired", "does not exist")


def error_text(err: object) -> str:
    """An error line, plus a next step when the provider says the model is gone."""
    text = f"error: {err}"
    if any(marker in str(err).lower() for marker in _MODEL_GONE):
        text += "\n→ The model isn't available. Pick another: /model (this session) or /setup (saved)."
    elif "status code: 402" in str(err).lower() or "insufficient_quota" in str(err).lower():
        text += "\n→ The provider wants credits or a plan. Switch provider with /setup."
    return text


def _short_error(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code} from {exc.request.url}"
    return (str(exc) or type(exc).__name__)[:200]


async def serve() -> None:
    # Keep the real stdout for the protocol; point fd 1 / sys.stdout at stderr.
    proto = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)
    sys.stdout = sys.stderr

    def emit(ev: str, **data: Any) -> None:
        proto.write(json.dumps({"ev": ev, **data}, default=str) + "\n")
        proto.flush()

    loop = asyncio.get_running_loop()
    inbox: asyncio.Queue = asyncio.Queue()

    def read_stdin() -> None:  # thread: portable blocking stdin reads (Windows pipes too)
        for raw in sys.stdin.buffer:
            try:
                msg = json.loads(raw.decode("utf-8"))
            except ValueError:
                continue
            loop.call_soon_threadsafe(inbox.put_nowait, msg)
        loop.call_soon_threadsafe(inbox.put_nowait, None)

    threading.Thread(target=read_stdin, daemon=True).start()
    session = Session(emit, onboard="--setup" in sys.argv)
    session.start()
    while (msg := await inbox.get()) is not None:
        session.handle(msg)


def main() -> int:
    load_dotenv()
    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
