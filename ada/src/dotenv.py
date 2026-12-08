"""Minimal .env loader, shared by every Nova-Secure entry point.

Kept as a standalone module (no other ada.src imports) so any entry point —
``ada.src.main``, ``ada.src.bridge``, or a future one — can load ``.env``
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


def update_dotenv(settings: dict[str, str | None], path: str = ".env") -> None:
    """Write settings into a .env file and os.environ.

    Existing keys are rewritten in place, new ones appended, ``None`` removes
    the key. Comments and every other line are kept.
    """
    p = Path(path)
    lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
    out: list[str] = []
    seen: set[str] = set()
    for line in lines:
        key = line.partition("=")[0].strip()
        if key in settings and not line.lstrip().startswith("#"):
            seen.add(key)
            if settings[key] is not None:
                out.append(f"{key}={settings[key]}")
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in settings.items() if k not in seen and v is not None]
    p.write_text("\n".join(out) + "\n", encoding="utf-8")
    for k, v in settings.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
