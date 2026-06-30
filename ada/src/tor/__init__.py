"""Tor / anonymity layer for CyberHarness.

Two pieces:

- :class:`~ada.src.tor.verification.TorVerificationGate` — verifies (does not
  assume) anonymity before any Tor-routed tool call. Hard-blocking on failure.
- :class:`~ada.src.tor.circuit_manager.CircuitManager` — rotates Tor circuits
  and reads exit-node info via the control port.

Configuration (env):
  ADA_TOR_PROXY_HOST   SOCKS5 host (default 127.0.0.1; ``tor-proxy`` in compose)
  ADA_TOR_SOCKS_PORT   SOCKS5 port (default 9050)
  ADA_TOR_CONTROL_PORT control port (default 9051)
  ADA_TOR_CONTROL_PASSWORD  optional control-port password
"""

from ada.src.tor.circuit_manager import CircuitManager
from ada.src.tor.verification import (
    TorStatus,
    TorVerificationError,
    TorVerificationGate,
    tor_http_proxy_url,
    tor_socks_url,
)

__all__ = [
    "CircuitManager",
    "TorStatus",
    "TorVerificationError",
    "TorVerificationGate",
    "tor_http_proxy_url",
    "tor_socks_url",
]
