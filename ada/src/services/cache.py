"""Simple on-disk JSON cache with TTL.

Used to avoid re-downloading large, slow-changing intelligence feeds on every
call — most importantly the ~15 MB MITRE ATT&CK bundle and the ~1 MB CISA KEV
catalog, which the agent tools would otherwise fetch on *every* invocation.

Cache location (first that applies):
  - ``$ADA_CACHE_DIR``
  - ``~/.cache/ada``
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

__all__ = ["DiskCache", "cache_dir"]


def cache_dir() -> Path:
    """Return (and create) the base cache directory."""
    base = os.environ.get("ADA_CACHE_DIR")
    path = Path(base) if base else Path.home() / ".cache" / "ada"
    path.mkdir(parents=True, exist_ok=True)
    return path


class DiskCache:
    """A namespaced JSON file cache with per-read TTL.

    Example::

        cache = DiskCache("mitre")
        data = cache.get_json("enterprise", max_age_s=86400)
        if data is None:
            data = download(...)
            cache.set_json("enterprise", data)
    """

    def __init__(self, namespace: str) -> None:
        self.dir = cache_dir() / namespace
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        return self.dir / f"{digest}.json"

    def age_seconds(self, key: str) -> float | None:
        """Age of a cached entry in seconds, or ``None`` if absent."""
        p = self._path(key)
        if not p.exists():
            return None
        return time.time() - p.stat().st_mtime

    def get_json(self, key: str, max_age_s: float | None = None) -> Any | None:
        """Return cached JSON for *key*, or ``None`` if missing/expired/corrupt."""
        p = self._path(key)
        if not p.exists():
            return None
        try:
            if max_age_s is not None and (time.time() - p.stat().st_mtime) > max_age_s:
                logger.debug("Cache expired for %s/%s", self.dir.name, key)
                return None
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Cache read failed for %s/%s: %s", self.dir.name, key, exc)
            return None

    def set_json(self, key: str, value: Any) -> None:
        """Write *value* (JSON-serialisable) to the cache for *key*."""
        p = self._path(key)
        try:
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(value), encoding="utf-8")
            tmp.replace(p)  # atomic on the same filesystem
        except Exception as exc:
            logger.warning("Cache write failed for %s/%s: %s", self.dir.name, key, exc)
