"""Shared HTTP helpers: retry with exponential backoff + jitter.

Transient failures (429 rate-limit, 5xx, timeouts, connection resets) are
common against public intelligence APIs. This wraps a GET so every client gets
consistent, bounded retry behaviour instead of failing on the first blip.
"""

from __future__ import annotations

import asyncio
import logging
import random
from typing import Any

import httpx

logger = logging.getLogger(__name__)

__all__ = ["get_json_with_retries", "RETRYABLE_STATUS"]

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


async def get_json_with_retries(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, str] | None = None,
    max_attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 20.0,
) -> Any:
    """GET *url* and return parsed JSON, retrying transient failures.

    Retries on :data:`RETRYABLE_STATUS` and on timeout/connection errors with
    exponential backoff + jitter. Non-retryable HTTP errors (e.g. 404, 403) are
    raised immediately via ``raise_for_status``.
    """
    last_exc: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            response = await client.get(url, params=params)
            if response.status_code in RETRYABLE_STATUS and attempt < max_attempts:
                delay = min(base_delay * (2 ** (attempt - 1)), max_delay) + random.uniform(0, 0.3)
                logger.warning(
                    "HTTP %d from %s — retry %d/%d in %.1fs",
                    response.status_code, url, attempt, max_attempts, delay,
                )
                await asyncio.sleep(delay)
                continue
            response.raise_for_status()
            return response.json()
        except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as exc:
            last_exc = exc
            if attempt >= max_attempts:
                raise
            delay = min(base_delay * (2 ** (attempt - 1)), max_delay) + random.uniform(0, 0.3)
            logger.warning(
                "Transient error %s from %s — retry %d/%d in %.1fs",
                type(exc).__name__, url, attempt, max_attempts, delay,
            )
            await asyncio.sleep(delay)

    if last_exc is not None:  # pragma: no cover - loop always returns or raises
        raise last_exc
    raise RuntimeError(f"get_json_with_retries exhausted attempts for {url}")
