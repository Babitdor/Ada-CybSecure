"""Tool integration framework for Shannon.

Mirrors apps/worker/src/tools/

Provides a registry of security tools with availability checking,
categorised access, and output-parsing wrappers that convert raw
tool output into Shannon's graph types.
"""

from .tool_registry import ToolRegistry, SecurityTool, ToolCommand

__all__ = [
    "ToolRegistry",
    "SecurityTool",
    "ToolCommand",
]
