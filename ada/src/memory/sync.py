"""Sync an AttackGraph into the durable memory stores."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

__all__ = ["sync_engagement"]


def sync_engagement(graph, engagement: str, neo4j=None, qdrant=None) -> None:
    """Mirror the graph into Neo4j and embed its findings into Qdrant.

    Both stores are optional and no-op when disabled.
    """
    if neo4j is not None and getattr(neo4j, "enabled", False):
        neo4j.sync_graph(graph, engagement)

    if qdrant is not None and getattr(qdrant, "enabled", False):
        items: list[tuple[str, str, dict]] = []
        for v in graph.vulnerabilities.values():
            text = " ".join(filter(None, [
                v.title, v.description,
                f"severity={v.severity}", f"cve={v.cve}", f"host={v.host}",
            ]))
            items.append((
                f"{engagement}:{v.id}",
                text,
                {
                    "engagement": engagement, "type": "vulnerability",
                    "cve": v.cve or "", "severity": v.severity,
                    "host": v.host, "title": v.title,
                },
            ))
        for h in graph.hosts.values():
            svc = ", ".join(s.fingerprint() for s in h.services)
            text = f"host {h.address} {h.hostname} {h.os} services: {svc}"
            items.append((
                f"{engagement}:host:{h.address}",
                text,
                {"engagement": engagement, "type": "host", "address": h.address},
            ))
        qdrant.upsert_findings(items)
