"""Durable engagement memory: Neo4j (graph) + Qdrant (semantic).

`MemoryStore` is a thin facade over both, built from the environment. When
neither is configured it is simply disabled and every call is a safe no-op, so
the rest of the system runs unchanged on the JSON attack graph.
"""

from __future__ import annotations

import logging
import re

from ada.src.memory.neo4j_store import Neo4jStore
from ada.src.memory.qdrant_store import QdrantStore
from ada.src.memory.sync import sync_engagement

logger = logging.getLogger(__name__)

__all__ = ["MemoryStore", "Neo4jStore", "QdrantStore", "sync_engagement"]

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class MemoryStore:
    """Combined graph + semantic memory."""

    def __init__(self) -> None:
        self.neo4j = Neo4jStore()
        self.qdrant = QdrantStore()

    @property
    def enabled(self) -> bool:
        return self.neo4j.enabled or self.qdrant.enabled

    def status(self) -> dict:
        return {"neo4j": self.neo4j.enabled, "qdrant": self.qdrant.enabled}

    def sync(self, graph, engagement: str) -> None:
        sync_engagement(graph, engagement, neo4j=self.neo4j, qdrant=self.qdrant)

    def search(self, query: str, engagement: str | None = None, limit: int = 5) -> str:
        """Answer a recall query from graph + semantic memory."""
        lines: list[str] = []

        # Exact graph answer for CVE questions.
        cve_match = _CVE_RE.search(query)
        if cve_match and self.neo4j.enabled:
            cve = cve_match.group(0).upper()
            hosts = self.neo4j.hosts_by_cve(cve, engagement)
            if hosts:
                lines.append(f"Hosts affected by {cve}: {', '.join(hosts)}")

        # Semantic recall.
        for hit in self.qdrant.search(query, limit=limit, engagement=engagement):
            md = hit.get("metadata") or {}
            tag = md.get("type", "item")
            lines.append(f"[{tag}] {hit.get('text', '')[:200]}")

        if not lines:
            return "No memory matches (or memory backends disabled)."
        return "\n".join(lines)

    def close(self) -> None:
        self.neo4j.close()
