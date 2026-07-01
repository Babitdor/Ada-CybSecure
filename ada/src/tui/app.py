"""Sentinel — the conversational AI security workstation (Textual TUI).

Layout:
  ┌───────────────────────────────┬──────────────┐
  │ transcript (chat)             │ Tasks        │
  │                               │ Assets       │
  │                               │ Findings     │
  │ > prompt                      │              │
  └───────────────────────────────┴──────────────┘

You talk to the ADA operator in natural language ("Analyze example.com"); it
plans, asks approval, runs sandboxed tools, and the right-hand panes update live
from the engagement attack graph. Slash commands manage engagements.
"""

from __future__ import annotations

import asyncio
import json

from langgraph.checkpoint.memory import InMemorySaver
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, Input, Markdown, Static

from ada.src.dotenv import load_dotenv
from ada.src.engagement import EngagementManager
from ada.src.operator import create_operator, resume_operator, stream_operator
from ada.src.tools.scope import Scope

# The Rust `ada` CLI launches the TUI as `python -m ada.src.tui.app` directly
# (bypassing ada.src.main entirely) — .env must be loaded here too, or
# ADA_EXECUTION_BACKEND / ADA_LLM_* silently never reach os.environ and every
# setting quietly falls back to its default (e.g. the host backend instead of
# the container one, with no error — tools just fail as "not on PATH").
load_dotenv()

_HELP = """[b]Commands[/b]
  /new <name> [scope…]   create/open an engagement (scope = domains or CIDRs)
  /open <name>           open an existing engagement
  /workspaces            list engagements
  /scope                 show scope    /scope add <x>    /scope all
  /import <path>         import a scan file into the graph
  /report [type]         generate a report (technical|executive|scorecard)
  /agent --list          list specialist agents
  /agent <name> <target> run one specialist agent against a target
  /tools                 tool / intel / cache health report
  /pipeline <url> <repo> run the full 5-phase web-pentest pipeline
  /circuit               verify Tor + rotate circuit (NEWNYM)
  /vnc                   open the interactive Tor Browser (noVNC)
  /help                  this help     /quit             exit

Then just type, e.g.:  Analyze scanme.nmap.org
"""

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_ROLE_LABEL = {"user": "You", "assistant": "Ada"}


class ChatMessage(Vertical):
    """One transcript entry: a role label plus its content.

    User input renders as plain text (``markup=False``) — arbitrary typed
    text must never be parsed as Rich markup. Assistant replies render
    through Textual's ``Markdown`` widget so the model's prose, lists, and
    code blocks actually format instead of dumping raw streamed text.
    System/status lines (the old ``_say()`` use case) keep Rich markup,
    matching every existing ``[color]...[/color]``-style call site.
    """

    DEFAULT_CSS = """
    ChatMessage { height: auto; margin: 0 0 1 0; }
    ChatMessage > .role { text-style: bold; }
    ChatMessage.-user > .role { color: $accent; }
    ChatMessage.-assistant > .role { color: $success; }
    ChatMessage Markdown { background: transparent; margin: 0; padding: 0; }
    """

    def __init__(self, role: str, text: str = "") -> None:
        super().__init__(classes=f"-{role}")
        self.role = role
        self._text = text

    def compose(self) -> ComposeResult:
        if self.role in ("user", "assistant"):
            yield Static(_ROLE_LABEL[self.role], classes="role")
        if self.role == "user":
            yield Static(self._text, markup=False)
        elif self.role == "assistant":
            yield Markdown(self._text, id="body")
        else:  # system / status line
            yield Static(self._text, markup=True)

    def append(self, chunk: str) -> None:
        """Append streamed text and re-render (assistant messages only)."""
        self._text += chunk
        if self.role == "assistant":
            self.query_one("#body", Markdown).update(self._text)


class ToolEntry(Static):
    """A single tool invocation in the Tasks pane: name + args + status icon."""

    _ICONS = {"running": ("▶", "yellow"), "done": ("✓", "green"), "error": ("✗", "red")}

    def __init__(self, tool: str, input_text: str = "") -> None:
        super().__init__(markup=True)
        self.tool = tool
        self.input_text = input_text
        self.status = "running"
        self._redraw()

    def _redraw(self) -> None:
        # Named _redraw, not _render — Widget._render() is Textual's own
        # internal layout/measurement hook; shadowing it crashes the
        # compositor (it expects a Visual back, not our None).
        icon, color = self._ICONS[self.status]
        suffix = f" [dim]{self.input_text}[/dim]" if self.input_text else ""
        self.update(f"[{color}]{icon} {self.tool}[/{color}]{suffix}")

    def mark_done(self) -> None:
        self.status = "done"
        self._redraw()

    def mark_error(self) -> None:
        self.status = "error"
        self._redraw()


class ApprovalModal(ModalScreen[list[dict]]):
    """Permission-prompt for a pending HITL interrupt.

    Styled like a coding-assistant tool-approval card (title bar, args as a
    syntax-highlighted code block, single-keypress y/n decisions) rather than
    a plain message box — mouse buttons still work for the same decision.

    v1: approve-all / reject-all per interrupt batch — no in-modal arg editing.
    """

    BINDINGS = [
        Binding("y", "approve", "Approve", show=True),
        Binding("enter", "approve", "Approve", show=False),
        Binding("n", "reject", "Reject", show=True),
        Binding("escape", "reject", "Reject", show=False),
    ]

    DEFAULT_CSS = """
    ApprovalModal { align: center middle; }
    #approval-box {
        width: 84%; max-width: 100; height: auto; max-height: 80%;
        border: round $warning; background: $surface;
    }
    #approval-title {
        width: 100%; background: $warning; color: $text;
        text-style: bold; padding: 0 1;
    }
    #approval-body { height: auto; max-height: 22; padding: 1 2; }
    #approval-body Markdown { background: transparent; margin-bottom: 1; }
    #approval-buttons { dock: bottom; height: 3; padding: 0 2 1 0; align: right middle; }
    #approval-buttons Button { margin-left: 1; min-width: 16; }
    """

    def __init__(self, request: dict) -> None:
        super().__init__()
        self.request = request  # HITLRequest: {"action_requests": [...], "review_configs": [...]}

    def compose(self) -> ComposeResult:
        with Vertical(id="approval-box"):
            yield Static("⚠  Approval required — intrusive tool call", id="approval-title")
            with VerticalScroll(id="approval-body"):
                for ar in self.request.get("action_requests", []):
                    yield Markdown(self._render_action(ar))
            with Horizontal(id="approval-buttons"):
                yield Button("✗ Reject (n)", id="reject", variant="error")
                yield Button("✓ Approve (y)", id="approve", variant="success")
        yield Footer()

    @staticmethod
    def _render_action(ar: dict) -> str:
        name = ar.get("name", "?")
        desc = ar.get("description", "")
        args_json = json.dumps(ar.get("args", {}), indent=2, default=str)
        body = f"**{name}**"
        if desc:
            body += f"\n\n{desc}"
        body += f"\n\n```json\n{args_json}\n```"
        return body

    def on_mount(self) -> None:
        self.query_one("#approve", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self._decide(approved=event.button.id == "approve")

    def action_approve(self) -> None:
        self._decide(approved=True)

    def action_reject(self) -> None:
        self._decide(approved=False)

    def _decide(self, *, approved: bool) -> None:
        n = len(self.request.get("action_requests", [])) or 1
        decision = "approve" if approved else "reject"
        self.dismiss([{"type": decision} for _ in range(n)])


class SentinelApp(App):
    CSS = """
    #left { width: 62%; }
    #right { width: 38%; }
    #transcript { height: 1fr; border: round $accent; padding: 0 1; }
    #prompt { dock: bottom; border: round $accent; }
    .pane { height: 1fr; border: round $primary; }
    .panetitle { dock: top; background: $primary; color: $text; padding: 0 1; }
    """
    BINDINGS = [
        ("ctrl+c", "quit", "Quit"),
        ("ctrl+d", "quit", "Quit"),
        ("ctrl+r", "report", "Report"),
        ("ctrl+t", "circuit", "Tor circuit"),
        ("ctrl+b", "vnc", "Tor Browser"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.manager = EngagementManager()
        self.engagement = None
        self.operator = None
        self.transport = "CLEARNET"
        self.checkpointer = InMemorySaver()
        self.pipeline_checkpointer = None  # lazily created on first /pipeline run

    # ── layout ───────────────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal():
            with Vertical(id="left"):
                yield VerticalScroll(id="transcript")
                yield Input(placeholder="Type a goal or /help …", id="prompt")
            with Vertical(id="right"):
                with Vertical(classes="pane"):
                    yield Static("Tasks", classes="panetitle")
                    yield VerticalScroll(id="tasks")
                with Vertical(classes="pane"):
                    yield Static("Assets", classes="panetitle")
                    yield DataTable(id="assets")
                with Vertical(classes="pane"):
                    yield Static("Findings", classes="panetitle")
                    yield DataTable(id="findings")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#assets", DataTable).add_columns("Host", "OS", "Ports")
        self.query_one("#findings", DataTable).add_columns("Sev", "Title", "Host", "CVE")
        self._say("[b]ADA — AI Security Operator[/b]")
        self._say(_HELP)
        existing = self.manager.list()
        if existing:
            self._say(f"Engagements: {', '.join(existing)}  —  /open <name>")
        else:
            self._say("No engagements yet — create one with [b]/new <name> <scope>[/b]")
        self.query_one("#prompt", Input).focus()

    # ── input handling ───────────────────────────────────────────────
    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        if text.startswith("/"):
            self._slash(text)
        elif self.engagement is None:
            self._say("[yellow]Open an engagement first: /new <name> <scope> or /open <name>[/yellow]")
        else:
            self._say_user(text)
            self._run_turn(text)

    def _slash(self, text: str) -> None:
        parts = text.split()
        cmd, args = parts[0], parts[1:]
        if cmd in ("/quit", "/exit"):
            self.exit()
        elif cmd == "/help":
            self._say(_HELP)
        elif cmd == "/workspaces":
            self._say("Engagements: " + (", ".join(self.manager.list()) or "(none)"))
        elif cmd == "/new":
            if not args:
                self._say("[yellow]Usage: /new <name> [scope domains/cidrs…][/yellow]")
                return
            name, scope_items = args[0], args[1:]
            scope = Scope()
            for item in scope_items:
                self._scope_add(scope, item)
            self.engagement = self.manager.create(name, scope=scope)
            self.operator = None
            self._say(f"[green]Created/opened engagement [b]{name}[/b][/green] — {scope.describe()}")
            self._refresh_panes()
        elif cmd == "/open":
            if not args:
                self._say("[yellow]Usage: /open <name>[/yellow]")
                return
            try:
                self.engagement = self.manager.open(args[0])
                self.operator = None
                self._say(f"[green]Opened [b]{args[0]}[/b][/green] — {self.engagement.scope.describe()}")
                self._refresh_panes()
            except KeyError as exc:
                self._say(f"[red]{exc}[/red]")
        elif cmd == "/scope":
            if self.engagement is None:
                self._say("[yellow]Open an engagement first.[/yellow]")
                return
            if not args:
                self._say(self.engagement.scope.describe())
            elif args[0] == "all":
                self.engagement.scope.allow_all = True
                self.engagement.save()
                self.operator = None
                self._say("[red]Scope enforcement DISABLED for this engagement.[/red]")
            elif args[0] == "add" and len(args) > 1:
                for item in args[1:]:
                    self._scope_add(self.engagement.scope, item)
                self.engagement.save()
                self.operator = None
                self._say(self.engagement.scope.describe())
            else:
                self._say("[yellow]Usage: /scope | /scope add <domain|cidr> | /scope all[/yellow]")
        elif cmd == "/import":
            if self.engagement is None or not args:
                self._say("[yellow]Usage (with an engagement open): /import <path>[/yellow]")
                return
            self._say(f"[cyan]> import {args[0]}[/cyan]")
            self._run_turn(f"Import the scan file at {args[0]} using import_scan, then summarize.")
        elif cmd == "/report":
            if self.engagement is None:
                self._say("[yellow]Open an engagement first.[/yellow]")
                return
            self._generate_report(args[0] if args else "technical")
        elif cmd == "/agent":
            if not args or args[0] == "--list":
                self._say(self._list_agents_text())
                return
            if self.engagement is None:
                self._say("[yellow]Open an engagement first.[/yellow]")
                return
            name, target = args[0], (args[1] if len(args) > 1 else None)
            if not target:
                self._say("[yellow]Usage: /agent <name> <target>[/yellow]")
                return
            self._say(f"[cyan]> agent {name} {target}[/cyan]")
            self._run_agent(name, target)
        elif cmd == "/tools":
            self._run_tools()
        elif cmd == "/pipeline":
            if self.engagement is None:
                self._say("[yellow]Open an engagement first.[/yellow]")
                return
            if len(args) < 2:
                self._say("[yellow]Usage: /pipeline <url> <repo>[/yellow]")
                return
            url, repo = args[0], args[1]
            self._say(f"[cyan]> pipeline {url} {repo}[/cyan]")
            self._run_pipeline(url, repo)
        elif cmd == "/circuit":
            self.action_circuit()
        elif cmd == "/vnc":
            self.action_vnc()
        else:
            self._say(f"[red]Unknown command {cmd}. /help for commands.[/red]")

    # ── Tor / report actions ─────────────────────────────────────────
    def action_report(self) -> None:
        if self.engagement is None:
            self._say("[yellow]Open an engagement first.[/yellow]")
            return
        self._generate_report("technical")

    def action_vnc(self) -> None:
        import webbrowser

        url = "http://localhost:6080"
        webbrowser.open(url)
        self._say(f"[cyan]Opening Tor Browser (noVNC) at {url} — "
                  f"start it with: docker compose -f infra/compose.yml --profile tor-browser up -d[/cyan]")

    @work(exclusive=False, group="report")
    async def _generate_report(self, report_type: str) -> None:
        from ada.src.services.reporting import generate_report

        self._say(f"[dim]generating {report_type} report…[/dim]")
        try:
            out = await asyncio.to_thread(
                generate_report, self.engagement, report_type=report_type, fmt="md"
            )
            self._say(f"[green]Report written:[/green] {out}")
        except Exception as exc:
            self._say(f"[red]Report failed: {exc}[/red]")

    @work(exclusive=False, group="circuit")
    async def action_circuit(self) -> None:
        from ada.src.tor.circuit_manager import CircuitManager

        self._say("[dim]verifying Tor + rotating circuit…[/dim]")
        mgr = CircuitManager()
        try:
            rotated = await mgr.new_circuit()
            status = await mgr.status()
            self.transport = "TOR" if status.active else "CLEARNET"
            self._say(f"[green]{status.describe()}[/green]"
                      + ("  (circuit rotated)" if rotated else ""))
        except Exception as exc:
            self.transport = "CLEARNET"
            self._say(f"[red]Tor not verified: {exc}[/red]")
        self._refresh_panes()

    @staticmethod
    def _scope_add(scope: Scope, item: str) -> None:
        if "/" in item or item.replace(".", "").isdigit():
            scope.cidrs.append(item)
        else:
            scope.domains.add(item.lower().lstrip("."))

    # ── operator turn (async worker) ─────────────────────────────────
    @work(exclusive=False, group="turn")
    async def _run_turn(self, text: str) -> None:
        if self.operator is None:
            self._say("[dim]building operator…[/dim]")
            self.operator = await create_operator(self.engagement, checkpointer=self.checkpointer)

        def resume(decisions: list[dict]):
            return resume_operator(
                self.operator, self.engagement.name, decisions, engagement=self.engagement
            )

        await self._drive_generic(stream_operator(
            self.operator, text, thread_id=self.engagement.name, engagement=self.engagement
        ), resume)

    async def _drive_generic(self, stream, resume_fn=None) -> None:
        """Consume a deepagents event stream, handling the HITL approval gate.

        Shared by the operator chat turn, ``/agent``, and any other caller
        whose stream is shaped like :func:`ada.src.agent_stream.astream_agent_turn`
        (token/tool_start/tool_end/approval_required/message/error). On
        ``approval_required`` this shows :class:`ApprovalModal`, then — if a
        ``resume_fn(decisions) -> AsyncIterator[dict]`` was supplied — recurses
        into the resumed stream. The recursive call already refreshes the
        panes, so this level returns without doing it twice.
        """
        transcript = self.query_one("#transcript", VerticalScroll)
        tasks = self.query_one("#tasks", VerticalScroll)
        assistant_msg: ChatMessage | None = None
        pending_tool: ToolEntry | None = None
        try:
            async for ev in stream:
                kind = ev.get("kind")
                if kind == "token":
                    if assistant_msg is None:
                        # Construct with the first chunk already in place — an empty
                        # Markdown widget crashes Textual's layout pass (zero blocks
                        # means no renderable "visual" to measure a content height for).
                        assistant_msg = ChatMessage("assistant", ev["text"])
                        await transcript.mount(assistant_msg)
                    else:
                        assistant_msg.append(ev["text"])
                    transcript.scroll_end(animate=False)
                elif kind == "tool_start":
                    pending_tool = ToolEntry(ev["tool"], str(ev.get("input", ""))[:80])
                    await tasks.mount(pending_tool)
                    tasks.scroll_end(animate=False)
                elif kind == "tool_end":
                    if pending_tool is not None:
                        pending_tool.mark_done()
                        pending_tool = None
                    else:
                        done = ToolEntry(ev.get("tool", "?"))
                        done.mark_done()
                        await tasks.mount(done)
                    tasks.scroll_end(animate=False)
                elif kind == "error":
                    if pending_tool is not None:
                        pending_tool.mark_error()
                        pending_tool = None
                    self._say(f"[red]error: {ev['error']}[/red]")
                elif kind == "approval_required":
                    decisions = await self.push_screen_wait(ApprovalModal(ev["request"]))
                    verb = "approved" if decisions[0]["type"] == "approve" else "rejected"
                    self._say(f"[yellow]{verb}[/yellow]")
                    if resume_fn is not None:
                        await self._drive_generic(resume_fn(decisions), resume_fn)
                    return
                elif kind == "message":
                    assistant_msg = None  # any further tokens start a fresh bubble
        finally:
            self._refresh_panes()

    # ── /agent, /tools (async workers) ─────────────────────────────────
    def _list_agents_text(self) -> str:
        from ada.src.types.agents import AGENTS
        from ada.src.types.standalone_agents import STANDALONE_AGENTS

        lines = ["[b]Specialist agents[/b] (use: /agent <name> <target>)"]
        for name, defn in STANDALONE_AGENTS.items():
            lines.append(f"  {name:<24} {defn.display_name}")
        lines.append("\n[dim]Pipeline-phase agents (run via /pipeline, not directly):[/dim]")
        lines.append("  " + ", ".join(AGENTS))
        return "\n".join(lines)

    @work(exclusive=False, group="agent")
    async def _run_agent(self, name: str, target: str) -> None:
        from ada.src.standalone import create_standalone_agent, resume_standalone_agent, stream_standalone_agent
        from ada.src.types.agents import get_any_agent_definition

        if get_any_agent_definition(name) is None:
            self._say(f"[red]Unknown agent '{name}'. /agent --list to see options.[/red]")
            return

        self._say("[dim]building agent…[/dim]")
        agent = await create_standalone_agent(
            name, target, self.engagement.workspace,
            scope=self.engagement.scope, checkpointer=self.checkpointer,
        )
        thread_id = f"{self.engagement.name}:agent:{name}"

        def resume(decisions: list[dict]):
            return resume_standalone_agent(agent, thread_id, decisions)

        await self._drive_generic(
            stream_standalone_agent(agent, name, target, thread_id=thread_id), resume
        )

    @work(exclusive=False, group="tools")
    async def _run_tools(self) -> None:
        from ada.src.services.tool_health import tool_doctor_report

        self._say("[dim]checking tools…[/dim]")
        report = await asyncio.to_thread(tool_doctor_report)
        self._say(report)

    # ── /pipeline (async worker) ─────────────────────────────────────
    @work(exclusive=False, group="pipeline")
    async def _run_pipeline(self, url: str, repo: str) -> None:
        from ada.src.pipeline import run_pipeline

        if self.pipeline_checkpointer is None:
            self.pipeline_checkpointer = InMemorySaver()

        thread_id = f"{self.engagement.name}:pipeline"
        self._say(f"[dim]starting pipeline against {url}…[/dim]")
        gen = await run_pipeline(
            web_url=url, repo_path=repo, stream=True,
            thread_id=thread_id, checkpointer_param=self.pipeline_checkpointer,
        )
        await self._drive_pipeline(gen, thread_id)

    async def _drive_pipeline(self, gen, thread_id: str) -> None:
        """Consume a ``run_pipeline(stream=True)`` chunk stream.

        Pipeline chunks are raw LangGraph ``astream()`` output
        (``{node_name: partial_PipelineState}``), a different shape from the
        deepagents-turn events :meth:`_drive_generic` handles — so this stays
        a separate, dedicated driver rather than being forced through it.
        """
        from ada.src.pipeline import resume_pipeline

        tasks = self.query_one("#tasks", VerticalScroll)
        try:
            async for chunk in gen:
                if not isinstance(chunk, dict):
                    continue
                for node, partial in chunk.items():
                    if not isinstance(partial, dict):
                        continue
                    if partial.get("current_phase"):
                        await tasks.mount(Static(f"[cyan]phase: {partial['current_phase']}[/cyan] ({node})"))
                        tasks.scroll_end(animate=False)
                    if partial.get("error"):
                        self._say(f"[red]pipeline error: {partial['error']}[/red]")
                    if partial.get("interrupted") and partial.get("interrupt_request"):
                        decisions = await self.push_screen_wait(
                            ApprovalModal(partial["interrupt_request"])
                        )
                        decision = "approved" if decisions[0]["type"] == "approve" else "rejected"
                        self._say(f"[yellow]pipeline {decision}[/yellow]")
                        result = await resume_pipeline(
                            thread_id, decision=decision,
                            checkpointer_param=self.pipeline_checkpointer,
                        )
                        if result.get("status") == "completed":
                            self._say("[green]pipeline complete[/green]")
                        return
                    if partial.get("status") == "completed":
                        self._say("[green]pipeline complete[/green]")
        finally:
            self._refresh_panes()

    # ── panes ────────────────────────────────────────────────────────
    def _refresh_panes(self) -> None:
        if self.engagement is None:
            return
        graph = self.engagement.load_graph()

        assets = self.query_one("#assets", DataTable)
        assets.clear()
        for host in list(graph.hosts.values())[:200]:
            ports = ",".join(str(p) for p in host.open_ports[:12])
            assets.add_row(host.hostname or host.address, host.os or "?", ports)

        findings = self.query_one("#findings", DataTable)
        findings.clear()
        vulns = sorted(graph.vulnerabilities.values(), key=lambda v: _SEV_ORDER.get(v.severity, 5))
        for v in vulns[:200]:
            findings.add_row(v.severity.upper(), (v.title or "")[:40], v.host or "", v.cve or "")

        sub = (f"{self.engagement.name} · {graph.stats['hosts']}H "
               f"{graph.stats['vulnerabilities']}V · {self.transport}")
        self.sub_title = sub

    def _say(self, text: str) -> None:
        """Mount a system/status line (Rich-markup text) into the transcript."""
        self._mount_chat(ChatMessage("system", text))

    def _say_user(self, text: str) -> None:
        """Mount the user's own chat message (plain text, no markup parsing)."""
        self._mount_chat(ChatMessage("user", text))

    def _mount_chat(self, message: "ChatMessage") -> None:
        transcript = self.query_one("#transcript", VerticalScroll)
        transcript.mount(message)
        transcript.scroll_end(animate=False)


def main() -> int:
    """Console entry point for `ada tui` / `sentinel`."""
    SentinelApp().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
