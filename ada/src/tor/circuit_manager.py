"""Tor circuit management via the control port.

``@CircuitManager`` requests new circuits (NEWNYM) and reads the current exit
node, using the Tor control port (default 9051). The ``stem`` library is an
optional dependency; when it is missing every method degrades to a clear,
non-fatal error so the rest of the harness still runs.

Used for: rotating identity between requests (rate-limit bypass, OpSec timing),
and surfacing the current exit country in the TUI header.
"""

from __future__ import annotations

import asyncio
import logging
import os

from ada.src.tor.verification import TorStatus, TorVerificationGate

logger = logging.getLogger(__name__)

__all__ = ["CircuitManager"]


def _control_host_port() -> tuple[str, int]:
    host = os.environ.get("ADA_TOR_PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("ADA_TOR_CONTROL_PORT", "9051"))
    return host, port


class CircuitManager:
    """Control a running Tor daemon's circuits via the control port."""

    def __init__(self, *, password: str | None = None) -> None:
        self.host, self.port = _control_host_port()
        self.password = password if password is not None else os.environ.get(
            "ADA_TOR_CONTROL_PASSWORD", ""
        )

    def _controller(self):
        """Open an authenticated stem controller (sync; run in a thread)."""
        try:
            from stem.control import Controller
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise RuntimeError(
                "stem is required for circuit control (pip install stem)"
            ) from exc

        controller = Controller.from_port(address=self.host, port=self.port)
        controller.authenticate(password=self.password or None)
        return controller

    async def new_circuit(self) -> bool:
        """Request a fresh Tor circuit (NEWNYM). Returns True on success."""

        def _signal() -> bool:
            from stem import Signal

            with self._controller() as controller:
                controller.signal(Signal.NEWNYM)
            return True

        try:
            ok = await asyncio.to_thread(_signal)
            if ok:
                logger.info("Requested new Tor circuit (NEWNYM)")
            return ok
        except Exception as exc:
            logger.warning("Could not rotate Tor circuit: %s", exc)
            return False

    async def status(self) -> TorStatus:
        """Return the current verified Tor status (exit IP / country)."""
        return await TorVerificationGate().verify()
