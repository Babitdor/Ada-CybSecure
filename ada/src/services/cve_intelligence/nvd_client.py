"""NVD (National Vulnerability Database) REST API v2.0 client.

Mirrors apps/worker/src/services/cve-intelligence/nvd-client.ts

Provides async access to the NVD CVE database with automatic rate limiting,
CVSS v3.1 and v2.0 score parsing, and CPE product matching. Supports both
authenticated (50 req/30s) and unauthenticated (5 req/30s) access.
"""

import asyncio
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)

__all__ = ["NVDClient", "NVDVulnerability"]


@dataclass
class NVDVulnerability:
    """Parsed vulnerability data from the NVD API.

    Contains all relevant fields from a CVE entry including CVSS scores,
    affected products (CPEs), weakness classifications (CWEs), and references.
    """

    cve_id: str
    description: str
    cvss_v3_score: float | None
    cvss_v3_vector: str | None
    cvss_v2_score: float | None
    severity: str  # critical / high / medium / low / none
    published: str
    modified: str
    references: list[str] = field(default_factory=list)
    affected_products: list[str] = field(default_factory=list)  # CPE strings
    weaknesses: list[str] = field(default_factory=list)  # CWE IDs
    exploitability_score: float | None = None
    impact_score: float | None = None


class NVDClient:
    """Client for the NVD (National Vulnerability Database) REST API v2.0.

    Rate limits:
        - Without API key: 5 requests per 30-second window
        - With API key:   50 requests per 30-second window

    Set the ``SHANNON_NVD_API_KEY`` environment variable for higher rate limits.
    Register for a key at https://nvd.nist.gov/developers/request-an-api-key.

    Example::

        async with NVDClient() as client:
            vuln = await client.get_cve("CVE-2021-44228")
            if vuln:
                print(f"{vuln.cve_id}: {vuln.severity} ({vuln.cvss_v3_score})")
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Rate-limit window: sleep between consecutive requests
    _RATE_DELAY_WITH_KEY = 0.6  # ~50 req / 30s
    _RATE_DELAY_WITHOUT_KEY = 6.0  # ~5 req / 30s

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.environ.get("SHANNON_NVD_API_KEY")
        self._rate_delay = (
            self._RATE_DELAY_WITH_KEY if self._api_key else self._RATE_DELAY_WITHOUT_KEY
        )
        self._last_request_time: float = 0.0

        headers: dict[str, str] = {"Accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        self._client = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(30.0, connect=10.0),
            follow_redirects=True,
        )

        logger.info(
            "NVD client initialised (api_key=%s, rate_delay=%.1fs)",
            "set" if self._api_key else "unset",
            self._rate_delay,
        )

    # ------------------------------------------------------------------
    # Context-manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "NVDClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def get_cve(self, cve_id: str) -> NVDVulnerability | None:
        """Fetch a single CVE by its identifier (e.g. ``CVE-2021-44228``).

        Returns ``None`` when the CVE is not found or a network error occurs.
        """
        params = {"cveId": cve_id}
        data = await self._rate_limited_request(params)
        if data is None:
            return None

        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            logger.warning("CVE %s not found in NVD", cve_id)
            return None

        return self._parse_cve(vulnerabilities[0])

    async def search_by_keyword(
        self,
        keyword: str,
        results_per_page: int = 20,
    ) -> list[NVDVulnerability]:
        """Search CVEs by free-text keyword.

        Args:
            keyword: Search term (e.g. ``"Apache HTTP Server"``).
            results_per_page: Max results to return (capped at 2000 by NVD).
        """
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": str(min(results_per_page, 2000)),
        }
        data = await self._rate_limited_request(params)
        if data is None:
            return []

        return [
            self._parse_cve(item) for item in data.get("vulnerabilities", [])
        ]

    async def search_by_cpe(self, cpe_name: str) -> list[NVDVulnerability]:
        """Search CVEs affecting a specific CPE product string.

        Args:
            cpe_name: Full or partial CPE 2.3 string, e.g.
                      ``cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*``.
        """
        params = {"cpeName": cpe_name}
        data = await self._rate_limited_request(params)
        if data is None:
            return []

        return [
            self._parse_cve(item) for item in data.get("vulnerabilities", [])
        ]

    async def get_recent(self, days: int = 7) -> list[NVDVulnerability]:
        """Get CVEs published or modified within the last *days* days.

        Uses the ``pubStartDate`` / ``pubEndDate`` query parameters with
        ISO-8601 timestamps.
        """
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=days)
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": "100",
        }
        data = await self._rate_limited_request(params)
        if data is None:
            return []

        return [
            self._parse_cve(item) for item in data.get("vulnerabilities", [])
        ]

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------

    def _parse_cve(self, cve_item: dict[str, Any]) -> NVDVulnerability:
        """Parse a single ``vulnerabilities[]`` element from the NVD response.

        The NVD API v2.0 wraps each CVE inside ``{"cve": {...}}``.
        """
        cve = cve_item.get("cve", cve_item)  # allow both wrapped and raw

        cve_id: str = cve.get("id", "UNKNOWN")

        # --- Description (prefer English) ---------------------------------
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and descriptions:
            description = descriptions[0].get("value", "")

        # --- Metrics -------------------------------------------------------
        metrics = cve.get("metrics", {})
        (
            cvss_v3_score,
            cvss_v3_vector,
            cvss_v2_score,
            severity,
            exploitability_score,
            impact_score,
        ) = self._extract_metrics(metrics)

        # --- References ----------------------------------------------------
        references = [
            ref.get("url", "")
            for ref in cve.get("references", [])
            if ref.get("url")
        ]

        # --- Affected products (CPE strings) --------------------------------
        affected_products: list[str] = []
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable", False):
                        criteria = match.get("criteria", "")
                        if criteria:
                            affected_products.append(criteria)

        # --- Weaknesses (CWE IDs) ------------------------------------------
        weaknesses: list[str] = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                cwe_val = desc.get("value", "")
                if cwe_val and cwe_val not in weaknesses:
                    weaknesses.append(cwe_val)

        return NVDVulnerability(
            cve_id=cve_id,
            description=description,
            cvss_v3_score=cvss_v3_score,
            cvss_v3_vector=cvss_v3_vector,
            cvss_v2_score=cvss_v2_score,
            severity=severity,
            published=cve.get("published", ""),
            modified=cve.get("lastModified", ""),
            references=references,
            affected_products=affected_products,
            weaknesses=weaknesses,
            exploitability_score=exploitability_score,
            impact_score=impact_score,
        )

    def _extract_metrics(
        self, metrics: dict[str, Any]
    ) -> tuple[float | None, str | None, float | None, str, float | None, float | None]:
        """Extract CVSS v3/v2 scores, vector string, severity, and sub-scores.

        Prefers CVSS v3.1 → v3.0 → v2.0. Returns the primary (NVD-sourced)
        metric when multiple sources exist.

        Returns:
            (cvss_v3_score, cvss_v3_vector, cvss_v2_score, severity,
             exploitability_score, impact_score)
        """
        cvss_v3_score: float | None = None
        cvss_v3_vector: str | None = None
        cvss_v2_score: float | None = None
        severity = "none"
        exploitability_score: float | None = None
        impact_score: float | None = None

        # Try CVSS v3.1 first, then v3.0
        for key in ("cvssMetricV31", "cvssMetricV30"):
            v3_metrics = metrics.get(key, [])
            if not v3_metrics:
                continue

            # Prefer the "Primary" (NVD) source
            primary = next(
                (m for m in v3_metrics if m.get("type") == "Primary"),
                v3_metrics[0],
            )
            cvss_data = primary.get("cvssData", {})
            cvss_v3_score = cvss_data.get("baseScore")
            cvss_v3_vector = cvss_data.get("vectorString")
            severity = cvss_data.get("baseSeverity", "NONE").lower()
            exploitability_score = primary.get("exploitabilityScore")
            impact_score = primary.get("impactScore")
            break

        # CVSS v2.0
        v2_metrics = metrics.get("cvssMetricV2", [])
        if v2_metrics:
            primary_v2 = next(
                (m for m in v2_metrics if m.get("type") == "Primary"),
                v2_metrics[0],
            )
            cvss_v2_score = primary_v2.get("cvssData", {}).get("baseScore")

            # Fallback severity from v2 if v3 didn't provide one
            if severity == "none" and primary_v2.get("baseSeverity"):
                severity = primary_v2["baseSeverity"].lower()

        return (
            cvss_v3_score,
            cvss_v3_vector,
            cvss_v2_score,
            severity,
            exploitability_score,
            impact_score,
        )

    # ------------------------------------------------------------------
    # HTTP transport
    # ------------------------------------------------------------------

    async def _rate_limited_request(self, params: dict[str, str]) -> dict[str, Any] | None:
        """Make a rate-limited GET request to the NVD API.

        Enforces a minimum delay between consecutive requests to stay within
        the NVD rate-limit window.  Returns the parsed JSON body, or ``None``
        on failure.
        """
        # Enforce rate limit
        now = asyncio.get_event_loop().time()
        elapsed = now - self._last_request_time
        if elapsed < self._rate_delay:
            wait = self._rate_delay - elapsed
            logger.debug("NVD rate-limit: sleeping %.2fs", wait)
            await asyncio.sleep(wait)

        self._last_request_time = asyncio.get_event_loop().time()

        try:
            logger.debug("NVD request: %s", params)
            response = await self._client.get(self.BASE_URL, params=params)
            response.raise_for_status()
            data: dict[str, Any] = response.json()
            total = data.get("totalResults", 0)
            logger.info(
                "NVD response: %d total results (returned %d)",
                total,
                data.get("resultsPerPage", 0),
            )
            return data

        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                logger.warning("NVD returned 404 for params %s", params)
                return None
            if exc.response.status_code == 403:
                logger.error(
                    "NVD returned 403 — API key may be invalid or rate limit exceeded"
                )
                return None
            if exc.response.status_code in (429, 503):
                wait = 10.0 if exc.response.status_code == 503 else max(self._rate_delay * 2, 6.0)
                logger.warning(
                    "NVD %d (%s), retrying once after %.0fs",
                    exc.response.status_code,
                    "rate-limited" if exc.response.status_code == 429 else "unavailable",
                    wait,
                )
                await asyncio.sleep(wait)
                try:
                    response = await self._client.get(self.BASE_URL, params=params)
                    response.raise_for_status()
                    return response.json()
                except Exception:
                    logger.error("NVD retry also failed")
                    return None
            logger.error("NVD HTTP error: %s", exc)
            return None

        except httpx.TimeoutException:
            logger.error("NVD request timed out for params %s", params)
            return None

        except Exception:
            logger.exception("Unexpected error during NVD request")
            return None
