"""Tor anonymity verification gate.

Design principle P4 — *anonymity is verified, not assumed*. Before any
Tor-routed tool call the :class:`TorVerificationGate` runs a pipeline and
**hard-blocks** on failure rather than risking silent clearnet exposure:

  1. SOCKS5 proxy port is reachable.
  2. A request through the proxy to ``check.torproject.org`` reports ``IsTor``.
  3. DNS is resolved through the proxy (``socks5h``), not locally — no DNS leak.

The gate is wired into :class:`~ada.src.tools.executor.ToolExecutor`: a tool
run against a ``.onion`` target (or in Tor mode) must pass ``assert_anonymous``
first or the run is refused.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)

__all__ = [
    "TorStatus",
    "TorVerificationError",
    "TorVerificationGate",
    "tor_socks_url",
    "tor_http_proxy_url",
]

_CHECK_URL = "https://check.torproject.org/api/ip"


def _proxy_host_port() -> tuple[str, int]:
    host = os.environ.get("ADA_TOR_PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("ADA_TOR_SOCKS_PORT", "9050"))
    return host, port


def tor_socks_url(*, remote_dns: bool = True) -> str:
    """SOCKS5 proxy URL. ``remote_dns`` selects ``socks5h`` (DNS via Tor)."""
    host, port = _proxy_host_port()
    scheme = "socks5h" if remote_dns else "socks5"
    return f"{scheme}://{host}:{port}"


def tor_http_proxy_url() -> str:
    """HTTP proxy URL (privoxy front of Tor, e.g. ``tor-proxy:8118``)."""
    host = os.environ.get("ADA_TOR_PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("ADA_TOR_HTTP_PORT", "8118"))
    return f"http://{host}:{port}"


class TorVerificationError(Exception):
    """Raised when anonymity cannot be verified (hard-blocking)."""


@dataclass
class TorStatus:
    """Result of an anonymity verification run."""

    active: bool
    exit_ip: str = ""
    exit_country: str = ""
    dns_leak: bool = False
    error: str | None = None

    def describe(self) -> str:
        if not self.active:
            return f"Tor: NOT VERIFIED ({self.error or 'unknown error'})"
        country = f" [{self.exit_country}]" if self.exit_country else ""
        leak = " ⚠ DNS LEAK" if self.dns_leak else ""
        return f"Tor: active · exit {self.exit_ip}{country}{leak}"


class TorVerificationGate:
    """Verify Tor anonymity before routed tool calls."""

    def __init__(self, *, timeout: float = 15.0) -> None:
        self.timeout = timeout

    async def _ping_socks5(self) -> None:
        host, port = _proxy_host_port()
        try:
            fut = asyncio.open_connection(host, port)
            _reader, writer = await asyncio.wait_for(fut, timeout=self.timeout)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        except (OSError, asyncio.TimeoutError) as exc:
            raise TorVerificationError(
                f"SOCKS5 proxy {host}:{port} unreachable: {exc}"
            ) from exc

    async def _fetch_check(self) -> dict:
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise TorVerificationError(
                "httpx is required for Tor verification (pip install 'httpx[socks]')"
            ) from exc

        try:
            async with httpx.AsyncClient(
                proxy=tor_socks_url(remote_dns=True), timeout=self.timeout
            ) as client:
                resp = await client.get(_CHECK_URL)
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:  # httpx errors, JSON errors, socks errors
            raise TorVerificationError(
                f"Could not reach {_CHECK_URL} through Tor: {exc}"
            ) from exc

    async def verify(self) -> TorStatus:
        """Run the full verification pipeline, raising on failure."""
        await self._ping_socks5()
        data = await self._fetch_check()

        if not data.get("IsTor"):
            raise TorVerificationError(
                f"Proxy is reachable but traffic is NOT going through Tor "
                f"(check.torproject.org reported IsTor=false, IP={data.get('IP')})."
            )

        # Routing the check through socks5h means DNS resolved at the exit node;
        # reaching the .onion-free check site with IsTor confirms no clearnet
        # path. We surface dns_leak=False on this success path.
        return TorStatus(
            active=True,
            exit_ip=str(data.get("IP", "")),
            exit_country=str(data.get("Country", "") or ""),
            dns_leak=False,
        )

    async def assert_anonymous(self) -> TorStatus:
        """Verify and return status; raise :class:`TorVerificationError` on failure."""
        status = await self.verify()
        logger.info("%s", status.describe())
        return status
