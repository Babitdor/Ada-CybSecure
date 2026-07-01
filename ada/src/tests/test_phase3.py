"""Tests for Phase 3 — containerized sandbox execution.

Offline/deterministic (no Docker, no network):
- backend selection from ADA_EXECUTION_BACKEND
- `docker run` argv construction (mount, security flags, image, command)
- host → container ("/work") path translation for tool output files
- ToolExecutor skips the host-PATH availability check for container backends

Run with:  python -m ada.src.tests.test_phase3
"""

import asyncio
import contextlib
import os
import sys
import tempfile
from pathlib import Path


async def test_backend_selection():
    from ada.src.tools.executor import (
        ContainerExecutionBackend,
        HostExecutionBackend,
        default_backend,
    )

    os.environ.pop("ADA_EXECUTION_BACKEND", None)
    assert isinstance(default_backend(), HostExecutionBackend)

    os.environ["ADA_EXECUTION_BACKEND"] = "container"
    try:
        assert isinstance(default_backend(), ContainerExecutionBackend)
    finally:
        del os.environ["ADA_EXECUTION_BACKEND"]
    print("  ✅ backend selection honors ADA_EXECUTION_BACKEND")


async def test_build_docker_argv():
    from ada.src.tools.executor import ContainerExecutionBackend

    with tempfile.TemporaryDirectory() as ws:
        out = str(Path(ws) / "scratchpad" / "nmap_out.xml")
        command = ["nmap", "-sV", "-oX", out, "example.com"]
        backend = ContainerExecutionBackend(image="ada-toolbox:test", network="ada-egress")
        argv = backend.build_docker_argv(command, ws)

        assert argv[0] == "docker" and argv[1] == "run"
        assert "--rm" in argv
        # capability + privilege hardening
        i = argv.index("--cap-drop")
        assert argv[i + 1] == "ALL"
        assert "no-new-privileges" in argv
        # workspace mount + workdir
        resolved = str(Path(ws).resolve())
        assert f"{resolved}:/work" in argv
        assert "-w" in argv and argv[argv.index("-w") + 1] == "/work"
        # network + image + resource limits
        assert argv[argv.index("--network") + 1] == "ada-egress"
        assert "ada-toolbox:test" in argv
        assert "--pids-limit" in argv and "--memory" in argv and "--cpus" in argv
        # the tool command is preserved after the image
        img_idx = argv.index("ada-toolbox:test")
        assert argv[img_idx + 1] == "nmap"
        print("  ✅ docker run argv has mount, hardening, limits, and command")


async def test_path_translation():
    from ada.src.tools.executor import ContainerExecutionBackend

    with tempfile.TemporaryDirectory() as ws:
        out = str(Path(ws) / "scratchpad" / "out.xml")
        command = ["nmap", "-sV", "-oX", out, "example.com"]
        backend = ContainerExecutionBackend()
        argv = backend.build_docker_argv(command, ws)

        # The workspace output path is rewritten to /work/...
        assert "/work/scratchpad/out.xml" in argv, argv
        # Non-path args and the target are untouched.
        assert "example.com" in argv
        assert "-oX" in argv and "-sV" in argv
        # The raw host path no longer appears as a command arg.
        assert out not in argv[argv.index("ada-toolbox:latest"):]
        print("  ✅ host workspace paths translated to /work; targets untouched")


async def test_executor_skips_host_check_for_container():
    from ada.src.tools.executor import ToolExecutor

    class FakeContainerBackend:
        checks_host_availability = False

        def __init__(self):
            self.ran = None

        async def run(self, command, *, cwd, timeout, network=None, env=None, image=None,
                       needs_raw_socket=False):
            self.ran = command
            return (0, "container stdout", "")

    backend = FakeContainerBackend()
    with tempfile.TemporaryDirectory() as ws:
        ex = ToolExecutor(ws, backend=backend)
        # nmap may not be installed on this host, but the container backend
        # carries its own toolset — the run must NOT fail with "not installed".
        result = await ex.run("nmap", "example.com")
        assert "not installed" not in (result.error or ""), result.error
        assert backend.ran is not None and backend.ran[0] == "nmap"
        assert result.exit_code == 0
    print("  ✅ container backend bypasses the host-PATH availability gate")


async def main() -> int:
    tests = [
        ("backend selection", test_backend_selection),
        ("docker argv", test_build_docker_argv),
        ("path translation", test_path_translation),
        ("container skips host check", test_executor_skips_host_check_for_container),
    ]

    print(f"\n{'='*50}")
    print("  Phase 3 — Sandbox Execution Tests")
    print(f"{'='*50}\n")

    passed = failed = 0
    for label, fn in tests:
        try:
            await fn()
            passed += 1
        except Exception as e:
            print(f"  ✗ {label}: {e}")
            import traceback
            traceback.print_exc()
            failed += 1

    print(f"\n{'='*50}")
    print(f"  Results: {passed} passed, {failed} failed")
    print(f"{'='*50}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(asyncio.run(main()))
