"""Qdrant semantic memory — embed findings/notes for natural-language recall.

Lets the operator answer fuzzy questions ("anything about exposed admin panels?")
over everything discovered, not just exact graph queries. Uses qdrant-client's
built-in **fastembed** embeddings (local ONNX, no API key).

Degrades gracefully: if `qdrant-client` isn't installed or `ADA_QDRANT_URL` is
unset / unreachable, the store is **disabled** and all methods become no-ops.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

__all__ = ["QdrantStore"]


class QdrantStore:
    COLLECTION = "ada_findings"

    def __init__(self, url: str | None = None) -> None:
        self.enabled = False
        self._client = None
        url = url or os.environ.get("ADA_QDRANT_URL")
        if not url:
            return
        try:
            from qdrant_client import QdrantClient

            self._client = QdrantClient(url=url)
            # `add`/`query` require the fastembed extra; surface that early.
            self._client.get_collections()
            self.enabled = True
            logger.info("Qdrant memory connected: %s", url)
        except Exception as exc:
            logger.warning("Qdrant unavailable (%s) — semantic memory disabled", exc)
            self._client = None

    def upsert_findings(self, items: list[tuple[str, str, dict]]) -> None:
        """Index findings. ``items`` = list of (id, text, metadata)."""
        if not self.enabled or not items:
            return
        try:
            self._client.add(
                collection_name=self.COLLECTION,
                documents=[text for _, text, _ in items],
                metadata=[meta for _, _, meta in items],
                ids=[doc_id for doc_id, _, _ in items],
            )
        except Exception as exc:
            logger.warning("Qdrant upsert failed: %s", exc)

    def search(self, query: str, limit: int = 5, engagement: str | None = None) -> list[dict]:
        """Semantic search; returns [{text, score, metadata}]."""
        if not self.enabled:
            return []
        try:
            kwargs: dict = {"collection_name": self.COLLECTION, "query_text": query, "limit": limit}
            if engagement:
                from qdrant_client import models
                kwargs["query_filter"] = models.Filter(
                    must=[models.FieldCondition(
                        key="engagement", match=models.MatchValue(value=engagement)
                    )]
                )
            hits = self._client.query(**kwargs)
            return [
                {"text": h.document, "score": getattr(h, "score", None), "metadata": h.metadata}
                for h in hits
            ]
        except Exception as exc:
            logger.warning("Qdrant search failed: %s", exc)
            return []
