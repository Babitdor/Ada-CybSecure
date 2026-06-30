"""Engagement workspaces — each assessment is a persistent project.

An engagement bundles everything for one assessment under
``engagements/<name>/``:

    engagements/acme/
        engagement.json     # metadata + scope
        attack_graph.json   # the living model (AttackGraph)
        deliverables/       # agent outputs
        scratchpad/         # raw tool output (evidence)
        scans/              # imported scan files
        reports/            # generated reports

The TUI/operator open one engagement at a time; switching engagements just
points the agents/tools at a different workspace directory. This is the
"workspace concept" + persistent memory the PRD describes.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from ada.src.tools.scope import Scope

__all__ = ["Engagement", "EngagementManager", "engagements_root"]

_META_FILE = "engagement.json"
_SUBDIRS = ("deliverables", "scratchpad", "scans", "reports")


def engagements_root() -> Path:
    """Base directory holding all engagements (``$ADA_ENGAGEMENTS`` or ./engagements)."""
    import os
    base = os.environ.get("ADA_ENGAGEMENTS", "./engagements")
    return Path(base)


@dataclass
class Engagement:
    """A single assessment workspace."""

    name: str
    path: Path
    scope: Scope = field(default_factory=Scope)
    created_at: str = ""
    description: str = ""

    # ── derived paths ────────────────────────────────────────────────
    @property
    def deliverables_dir(self) -> Path:
        return self.path / "deliverables"

    @property
    def scans_dir(self) -> Path:
        return self.path / "scans"

    @property
    def reports_dir(self) -> Path:
        return self.path / "reports"

    @property
    def workspace(self) -> str:
        """The path agents/tools treat as the engagement workspace root."""
        return str(self.path)

    @property
    def graph_dir(self) -> str:
        """Where the attack graph lives — same path the tools write to."""
        from ada.src.services.git_manager import deliverables_dir
        return str(deliverables_dir(self.workspace))

    # ── persistence ──────────────────────────────────────────────────
    def _meta_path(self) -> Path:
        return self.path / _META_FILE

    def save(self) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        for sub in _SUBDIRS:
            (self.path / sub).mkdir(exist_ok=True)
        self._meta_path().write_text(
            json.dumps(
                {
                    "name": self.name,
                    "created_at": self.created_at,
                    "description": self.description,
                    "scope": self.scope.to_dict(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path) -> "Engagement":
        meta = json.loads((path / _META_FILE).read_text(encoding="utf-8"))
        return cls(
            name=meta.get("name", path.name),
            path=path,
            scope=Scope.from_dict(meta.get("scope", {})),
            created_at=meta.get("created_at", ""),
            description=meta.get("description", ""),
        )

    def load_graph(self):
        """Load the engagement's attack graph (the living model)."""
        from ada.src.services.knowledge_graph import AttackGraph

        return AttackGraph.load_from_workspace(self.graph_dir)

    def stats(self) -> dict:
        """Quick counts from the engagement's attack graph (for the UI)."""
        return self.load_graph().stats


class EngagementManager:
    """Create, list, and open engagements under :func:`engagements_root`."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or engagements_root()

    def list(self) -> list[str]:
        if not self.root.exists():
            return []
        return sorted(
            p.name for p in self.root.iterdir()
            if p.is_dir() and (p / _META_FILE).exists()
        )

    def exists(self, name: str) -> bool:
        return (self.root / name / _META_FILE).exists()

    def create(
        self,
        name: str,
        *,
        scope: Scope | None = None,
        description: str = "",
    ) -> Engagement:
        """Create a new engagement (or open it if it already exists)."""
        path = self.root / name
        if (path / _META_FILE).exists():
            return self.open(name)
        eng = Engagement(
            name=name,
            path=path,
            scope=scope or Scope(),
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            description=description,
        )
        eng.save()
        return eng

    def open(self, name: str) -> Engagement:
        path = self.root / name
        if not (path / _META_FILE).exists():
            raise KeyError(f"No engagement named {name!r} (have: {', '.join(self.list()) or 'none'})")
        return Engagement.load(path)
