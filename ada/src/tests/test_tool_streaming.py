"""Tests for live tool output streaming.

Covers:
- ``_exec_iter`` yields lines from both pipes as they arrive, then a terminal
  ``(None, exit_code)`` sentinel.
- ``ToolExecutor.run_streaming`` yields ``(stream, chunk)`` pairs and a terminal
  ``("end", json)`` event.
- ``astream_agent_turn`` surfaces ``tool_output`` events from ``on_custom_event``.

Run with:  python -m pytest ada/src/tests/test_tool_streaming.py -q
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest


# ── _exec_iter ────────────────────────────────────────────────────────


async def test_exec_iter_yields_lines_and_terminal_sentinel():
    from ada.src.tools.executor import _exec_iter

    # A command that writes to both stdout and stderr, then exits 0.
    if os.name == "nt":
        cmd = ["python", "-c", "import sys; sys.stdout.write('out1\\n'); sys.stderr.write('err1\\n'); sys.exit(0)"]
    else:
        cmd = ["sh", "-c", "echo out1; echo err1 >&2; exit 0"]

    lines: list[tuple[str | None, str]] = []
    async for stream, chunk in _exec_iter(cmd, cwd=None, timeout=10):
        lines.append((stream, chunk))

    # At least one stdout line, one stderr line, and the terminal sentinel.
    out_lines = [c for s, c in lines if s == "out"]
    err_lines = [c for s, c in lines if s == "err"]
    terminal = [c for s, c in lines if s is None]

    assert any("out1" in c for c in out_lines)
    assert any("err1" in c for c in err_lines)
    assert len(terminal) == 1
    assert terminal[0] == "0"


async def test_exec_iter_timeout_kills_process():
    from ada.src.tools.executor import _exec_iter

    if os.name == "nt":
        cmd = ["python", "-c", "import time; time.sleep(30)"]
    else:
        cmd = ["sleep", "30"]

    with pytest.raises(asyncio.TimeoutError):
        async for _ in _exec_iter(cmd, cwd=None, timeout=1):
            pass


# ── ToolExecutor.run_streaming ─────────────────────────────────────────


async def test_run_streaming_yields_lines_and_end_event(tmp_path):
    from ada.src.tools.executor import HostExecutionBackend, ToolExecutor
    from ada.src.tools.tool_registry import SecurityTool, ToolCommand, ToolRegistry

    # A tool whose template prints two lines to stdout. The argv comes from
    # the template; `binary` is only used for the host-PATH availability check.
    registry = ToolRegistry()
    registry.register(SecurityTool(
        name="echo_test",
        description="test echo tool",
        category="recon",
        binary="python",
        commands={
            "default": ToolCommand(
                name="default",
                description="print a couple of lines",
                command_template='python -c "print(\'line one\'); print(\'line two\')"',
                output_format="text",
            )
        },
    ))

    # Pin the host backend: the entry points call ``load_dotenv()``, which
    # can set ADA_EXECUTION_BACKEND=container from .env. An unpinned executor
    # would then need Docker, and the container path cannot stream lines.
    executor = ToolExecutor(
        str(tmp_path), registry=registry, backend=HostExecutionBackend()
    )

    events: list[tuple[str, str]] = []
    async for kind, value in executor.run_streaming("echo_test", "unused"):
        events.append((kind, value))

    out_events = [(k, v) for k, v in events if k == "out"]
    end_events = [(k, v) for k, v in events if k == "end"]

    assert out_events, f"no out events; full stream: {events!r}"
    assert len(end_events) == 1
    assert any("line one" in v for _, v in out_events)

    end_data = json.loads(end_events[0][1])
    assert end_data["tool"] == "echo_test"
    assert end_data["exit_code"] == 0
    assert end_data["streamed"] is True


async def test_run_streaming_unknown_tool_yields_error_end(tmp_path):
    from ada.src.tools.executor import ToolExecutor

    executor = ToolExecutor(str(tmp_path))

    events: list[tuple[str, str]] = []
    async for kind, value in executor.run_streaming("nonexistent_tool", "unused"):
        events.append((kind, value))

    assert len(events) == 1
    kind, value = events[0]
    assert kind == "end"
    data = json.loads(value)
    assert "Unknown tool" in data["error"]


async def test_run_streaming_container_backend_is_buffered_not_live(tmp_path):
    """A non-host backend cannot tail pipes, so it emits one buffered chunk
    and flags the run ``streamed: false`` instead of faking liveness."""
    from ada.src.tools.executor import ToolExecutor
    from ada.src.tools.tool_registry import SecurityTool, ToolCommand, ToolRegistry

    class FakeContainerBackend:
        checks_host_availability = False

        def __init__(self) -> None:
            self.calls: list[list[str]] = []

        async def run(self, command, *, cwd, timeout, network, env, image, needs_raw_socket=False):
            self.calls.append(list(command))
            return 0, "buffered stdout line\n", ""

    registry = ToolRegistry()
    registry.register(SecurityTool(
        name="echo_test",
        description="test echo tool",
        category="recon",
        binary="definitely-not-on-path",
        commands={
            "default": ToolCommand(
                name="default",
                description="print",
                command_template='echo hi',
                output_format="text",
            )
        },
    ))

    backend = FakeContainerBackend()
    executor = ToolExecutor(str(tmp_path), registry=registry, backend=backend)

    # A container backend carries its own toolset, so host PATH is irrelevant.
    assert executor.is_streamable is False

    events = [(k, v) async for k, v in executor.run_streaming("echo_test", "unused")]

    assert [k for k, _ in events] == ["out", "end"]
    assert "buffered stdout line" in events[0][1]
    data = json.loads(events[1][1])
    assert data["exit_code"] == 0
    assert data["streamed"] is False
    assert backend.calls, "the buffered backend should have been invoked"


async def test_run_streaming_inner_dispatches_tool_output_events(monkeypatch, tmp_path):
    """The tool wrapper turns each stream line into a ``tool_output`` custom
    event and turns the terminal payload into an ExecuteResult."""
    import langchain_core.callbacks as callbacks

    from ada.src.tools.agent_tools import _run_streaming_inner
    from ada.src.tools.executor import ToolExecutor
    from ada.src.tools.tool_registry import SecurityTool, ToolCommand, ToolRegistry

    dispatched: list[dict] = []

    def fake_dispatch(name, data, *, config=None):
        dispatched.append({"name": name, "data": data})

    monkeypatch.setattr(callbacks, "dispatch_custom_event", fake_dispatch)

    class StubBackend:
        checks_host_availability = False

        async def run(self, command, *, cwd, timeout, network, env, image, needs_raw_socket=False):
            return 0, "buffered stdout line\n", ""

    registry = ToolRegistry()
    registry.register(SecurityTool(
        name="echo_test", description="t", category="recon", binary="nope",
        commands={"default": ToolCommand(name="default", description="d",
                                         command_template='echo hi', output_format="text")},
    ))

    executor = ToolExecutor(str(tmp_path), registry=registry, backend=StubBackend())

    result = await _run_streaming_inner(executor, "echo_test", "example.com", "", str(tmp_path))

    assert result.exit_code == 0
    assert result.tool == "echo_test"
    assert len(dispatched) == 1
    assert dispatched[0]["name"] == "tool_output"
    assert dispatched[0]["data"]["stream"] == "out"
    assert "buffered stdout line" in dispatched[0]["data"]["text"]
    assert dispatched[0]["data"]["tool"] == "echo_test"


# ── agent_stream tool_output events ────────────────────────────────────


async def test_agent_stream_surfaces_tool_output_events():
    """When the agent emits on_custom_event('tool_output'), astream_agent_turn
    yields a tool_output event."""
    from ada.src.agent_stream import astream_agent_turn

    class FakeAgent:
        async def astream_events(self, _input, _config, *, version):
            # Simulate a tool_start, then a custom event, then tool_end.
            yield {"event": "on_tool_start", "name": "nmap", "data": {"input": {"target": "x"}}}
            yield {"event": "on_custom_event", "name": "tool_output",
                   "data": {"tool": "nmap", "stream": "out", "text": "Starting Nmap..."}}
            yield {"event": "on_custom_event", "name": "tool_output",
                   "data": {"tool": "nmap", "stream": "out", "text": "Port 80 open"}}
            yield {"event": "on_tool_end", "name": "nmap", "data": {"output": "done"}}

        async def aget_state(self, _config):
            class State:
                next = ()
                interrupts = []
            return State()

    events = []
    async for ev in astream_agent_turn(FakeAgent(), "test", config={}):
        events.append(ev)

    tool_outputs = [e for e in events if e.get("kind") == "tool_output"]
    assert len(tool_outputs) == 2
    assert tool_outputs[0]["tool"] == "nmap"
    assert tool_outputs[0]["stream"] == "out"
    assert "Starting Nmap" in tool_outputs[0]["text"]
    assert "Port 80 open" in tool_outputs[1]["text"]


def test_raw_output_path_is_reported_as_agent_virtual_path(tmp_path):
    """Regression: the agent got a Windows host path, which its file tools reject."""
    from ada.src.tools.agent_tools import _agent_path

    assert _agent_path(tmp_path / "scratchpad" / "nmap.xml", str(tmp_path)) == "/scratchpad/nmap.xml"
    assert _agent_path(None, str(tmp_path)) is None
    outside = tmp_path.parent / "elsewhere.txt"
    assert _agent_path(outside, str(tmp_path)) == str(outside)
