"""Plugin discovery via PyPI entry points (P5 — plugin-first extensibility).

Third-party and custom tools install as pip packages that expose an entry point
in the ``ada.tools`` group (``cyberharness.tools`` is also accepted). At startup
the harness discovers them with :func:`importlib.metadata.entry_points` and calls
each package's ``register(harness)`` function.

Example plugin ``pyproject.toml``::

    [project.entry-points."ada.tools"]
    my_scanner = "my_plugin:register"

and ``my_plugin.py``::

    def register(harness):
        harness.register_tool(
            name="my_scanner",
            executor=run_my_scanner,      # sync or async callable
            requires_tor=True,            # routed through the Tor gate
            agent_affinity="dark-web-intel",
            description="Scan an onion site for X.",
        )

Discovery is best-effort: a plugin that fails to load logs a warning and is
skipped rather than crashing the harness.
"""

from __future__ import annotations

import logging
import os
from importlib.metadata import entry_points
from typing import Any, Callable

logger = logging.getLogger(__name__)

__all__ = ["PluginHarness", "load_plugins", "PLUGIN_GROUPS"]

# Entry-point groups scanned for plugins. ``ada.tools`` is canonical; the
# ``cyberharness.tools`` alias matches the product-name plan.
PLUGIN_GROUPS = ("ada.tools", "cyberharness.tools")


class PluginHarness:
    """The object passed to each plugin's ``register(harness)`` function.

    Bridges plugins to the two extension points the agents read from:
    :class:`~ada.src.tools.tool_registry.ToolRegistry` (CLI security tools) and
    ``agent_tools.TOOL_FACTORIES`` (LangChain tools agents can call).
    """

    def __init__(self, registry: Any) -> None:
        self.registry = registry
        self.loaded_tools: list[str] = []

    def register_cli_tool(self, tool: Any) -> None:
        """Register a :class:`SecurityTool` (a templated CLI tool)."""
        self.registry.register(tool)
        self.loaded_tools.append(getattr(tool, "name", "?"))

    def register_tool(
        self,
        *,
        name: str,
        executor: Callable[..., Any],
        description: str | None = None,
        requires_tor: bool = False,
        agent_affinity: str | None = None,
        schema: dict | None = None,
    ) -> None:
        """Register an agent-callable tool backed by *executor*.

        ``executor`` may be sync or async. ``requires_tor`` / ``agent_affinity``
        are recorded on the tool for routing/affinity; the executor itself is
        responsible for honoring them (or it can call the harness's Tor helpers).
        """
        import asyncio
        import inspect

        from langchain_core.tools import StructuredTool

        from ada.src.tools.agent_tools import TOOL_FACTORIES

        doc = description or (inspect.getdoc(executor) or f"Plugin tool {name}.")

        def factory(_workspace: str, _scope: Any = None) -> StructuredTool:
            if asyncio.iscoroutinefunction(executor):
                tool = StructuredTool.from_function(coroutine=executor, name=name, description=doc)
            else:
                tool = StructuredTool.from_function(func=executor, name=name, description=doc)
            # Stash routing hints for callers that want them.
            tool.metadata = {**(tool.metadata or {}), "requires_tor": requires_tor,
                             "agent_affinity": agent_affinity, "plugin": True}
            return tool

        TOOL_FACTORIES[name] = factory
        self.loaded_tools.append(name)
        logger.debug("Plugin registered agent tool %r (requires_tor=%s)", name, requires_tor)


def load_plugins(registry: Any, *, groups: tuple[str, ...] = PLUGIN_GROUPS) -> list[str]:
    """Discover and load plugins, returning the loaded plugin entry-point names.

    Set ``ADA_DISABLE_PLUGINS=1`` to skip discovery entirely.
    """
    if os.environ.get("ADA_DISABLE_PLUGINS", "").lower() in ("1", "true", "yes"):
        return []

    harness = PluginHarness(registry)
    loaded: list[str] = []
    seen: set[str] = set()

    for group in groups:
        try:
            eps = entry_points(group=group)
        except TypeError:  # pragma: no cover - very old importlib API
            eps = entry_points().get(group, [])  # type: ignore[attr-defined]
        for ep in eps:
            if ep.name in seen:
                continue
            seen.add(ep.name)
            try:
                register_fn = ep.load()
                register_fn(harness)
                loaded.append(ep.name)
                logger.info("Loaded plugin: %s", ep.name)
            except Exception as exc:  # a bad plugin must not break startup
                logger.warning("Failed to load plugin %r: %s", ep.name, exc)

    return loaded
