"""Tool / intelligence / cache health report — shared by `/tools` (TUI) and tests.

Used to be duplicated as `main.py:run_tools_command`'s print statements; this
is the same content as a plain string so both the TUI slash command and any
test can call one implementation.
"""

from __future__ import annotations

import os


def tool_doctor_report() -> str:
    """Render tool availability, plugin discovery, intel keys, and cache health."""
    from ada.src.services.cache import cache_dir
    from ada.src.tools.tool_registry import ToolRegistry

    registry = ToolRegistry()
    lines = [registry.summary()]

    lines.append("\nPlugins (ada.tools entry points):")
    if registry.plugins:
        lines.extend(f"  ✓ {name}" for name in registry.plugins)
    else:
        lines.append("  none discovered")

    lines.append("\nIntelligence sources:")
    lines.append(
        f"  NVD API key:  {'set' if os.environ.get('ADA_NVD_API_KEY') else 'unset (lower rate limit)'}"
    )
    lines.append(
        f"  LLM provider: ollama ({os.environ.get('ADA_LLM_MODEL', 'deepseek-v4-flash:cloud')}"
        f" @ {os.environ.get('ADA_LLM_BASE_URL', 'http://localhost:11434')})"
    )

    lines.append("\nCache:")
    base = cache_dir()
    lines.append(f"  Directory: {base}")
    for ns in ("mitre", "kev"):
        d = base / ns
        files = list(d.glob("*.json")) if d.exists() else []
        lines.append(f"  {ns}: {'cached' if files else 'empty'}")

    availability = registry.check_all()
    available = sum(1 for v in availability.values() if v)
    lines.append(f"\n{available}/{len(availability)} tools available on PATH.")

    return "\n".join(lines)
