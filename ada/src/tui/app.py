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

from langgraph.checkpoint.memory import InMemorySaver
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, Input, RichLog, Static

from ada.src.engagement import EngagementManager
from ada.src.operator import create_operator, stream_operator
from ada.src.tools.scope import Scope

_HELP = """[b]Commands[/b]
  /new <name> [scope…]   create/open an engagement (scope = domains or CIDRs)
  /open <name>           open an existing engagement
  /workspaces            list engagements
  /scope                 show scope    /scope add <x>    /scope all
  /import <path>         import a scan file into the graph
  /report [type]         generate a report (technical|executive|scorecard)
  /circuit               verify Tor + rotate circuit (NEWNYM)
  /vnc                   open the interactive Tor Browser (noVNC)
  /help                  this help     /quit             exit

Then just type, e.g.:  Analyze scanme.nmap.org
"""

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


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

    # ── layout ───────────────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal():
            with Vertical(id="left"):
                yield RichLog(id="transcript", wrap=True, markup=True, highlight=True)
                yield Input(placeholder="Type a goal or /help …", id="prompt")
            with Vertical(id="right"):
                with Vertical(classes="pane"):
                    yield Static("Tasks", classes="panetitle")
                    yield RichLog(id="tasks", wrap=True, markup=True)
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
            self._say(f"[b cyan]> {text}[/b cyan]")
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
        tasks = self.query_one("#tasks", RichLog)
        if self.operator is None:
            self._say("[dim]building operator…[/dim]")
            self.operator = await create_operator(self.engagement, checkpointer=self.checkpointer)
        try:
            async for ev in stream_operator(
                self.operator, text, thread_id=self.engagement.name, engagement=self.engagement
            ):
                kind = ev.get("kind")
                if kind == "token":
                    self.query_one("#transcript", RichLog).write(ev["text"], expand=False)
                elif kind == "tool_start":
                    tasks.write(f"[yellow]▶ {ev['tool']}[/yellow] {str(ev.get('input',''))[:60]}")
                elif kind == "tool_end":
                    tasks.write(f"[green]✓ {ev['tool']}[/green]")
                elif kind == "error":
                    self._say(f"[red]error: {ev['error']}[/red]")
                elif kind == "message":
                    pass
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
        self.query_one("#transcript", RichLog).write(text)


def main() -> int:
    """Console entry point for `ada tui` / `sentinel`."""
    SentinelApp().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
