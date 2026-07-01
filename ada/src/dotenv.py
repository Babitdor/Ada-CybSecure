"""Minimal .env loader, shared by every Ada entry point.

Kept as a standalone module (no other Ada imports) so any entry point —
``ada.src.main``, ``ada.src.tui.app``, or a future one — can load ``.env``
without pulling in heavier dependencies just for this one function.
"""

from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ.

    Existing environment variables always win (never overwritten).
    """
    p = Path(path)
    if not p.exists():
        return
    with open(p) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip("\"'")
            if key and key not in os.environ:
                os.environ[key] = val
