"""CISA Known Exploited Vulnerabilities (KEV) catalog client.

Mirrors apps/worker/src/services/cve-intelligence/cisa-kev.ts

The CISA KEV catalog lists CVEs that are **actively exploited in the wild**.
Vulnerabilities present in this catalog should be treated with the highest
urgency. This client fetches the catalog, provides CVE lookups, and supports
keyword search across all entries.
"""

import logging
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger(__name__)

__all__ = ["CISAKEVClient", "KEVEntry"]


@dataclass
class KEVEntry:
    """A single entry from the CISA Known Exploited Vulnerabilities catalog.

    Attributes:
        cve_id: CVE identifier (e.g. ``CVE-2021-44228``).
        vendor: Vendor/project name (e.g. ``Apache``).
        product: Product name (e.g. ``Log4j``).
        name: Vulnerability name as listed by CISA.
        description: Short description of the vulnerability.
        date_added: Date the CVE was added to the KEV catalog (YYYY-MM-DD).
        due_date: Remediation due date for federal agencies (YYYY-MM-DD).
        required_action: CISA-prescribed remediation action.
        known_ransomware: Whether the CVE is associated with ransomware campaigns.
        notes: Additional notes from CISA.
    """

    cve_id: str
    vendor: str
    product: str
    name: str
    description: str
    date_added: str
    due_date: str
    required_action: str
    known_ransomware: bool
    notes: str


class CISAKEVClient:
    """Client for the CISA Known Exploited Vulnerabilities catalog.

    This is a critical threat-intelligence feed — CVEs in KEV are actively
    exploited in the wild and require immediate attention.

    The catalog is a single JSON file (~1 MB) published at a stable URL. This
    client downloads it once and caches in memory with an index for O(1) CVE
    lookups.

    Example::

        async with CISAKEVClient() as client:
            catalog = await client.fetch_catalog()
            print(f"KEV contains {len(catalog)} actively exploited CVEs")

            if await client.is_known_exploited("CVE-2021-44228"):
                print("Log4Shell is actively exploited!")
    """

    KEV_URL = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )

    # Disk-cache TTL — the KEV catalog updates at most a few times per day.
    _CACHE_TTL_S = 6 * 3600

    def __init__(self) -> None:
        self._client = httpx.AsyncClient(
            headers={
                "Accept": "application/json",
                "User-Agent": "Shannon-CVE-Intelligence/1.0",
            },
            timeout=httpx.Timeout(30.0, connect=10.0),
            follow_redirects=True,
        )
        # In-memory cache
        self._catalog: list[KEVEntry] = []
        self._cve_index: dict[str, KEVEntry] = {}
        self._loaded = False

    # ------------------------------------------------------------------
    # Context-manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "CISAKEVClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def fetch_catalog(self) -> list[KEVEntry]:
        """Download and return the full KEV catalog.

        Results are cached — subsequent calls return the cached catalog without
        re-downloading. Call ``refresh()`` to force a fresh download.

        Returns:
            List of all KEV entries. Empty list on network failure.
        """
        if self._loaded:
            return self._catalog

        # Try the disk cache first (catalog changes at most daily).
        from ada.src.services.cache import DiskCache
        from ada.src.services.cve_intelligence._http import get_json_with_retries

        cache = DiskCache("kev")
        data = cache.get_json("catalog", max_age_s=self._CACHE_TTL_S)

        if data is None:
            try:
                logger.info("Downloading CISA KEV catalog...")
                data = await get_json_with_retries(self._client, self.KEV_URL)
                cache.set_json("catalog", data)
            except httpx.HTTPStatusError as exc:
                logger.error(
                    "Failed to download KEV catalog: HTTP %d", exc.response.status_code
                )
                # Fall back to a stale cache entry if one exists.
                data = cache.get_json("catalog", max_age_s=None)
                if data is None:
                    return []
            except (httpx.TimeoutException, httpx.ConnectError):
                logger.error("KEV catalog download timed out or host unreachable")
                data = cache.get_json("catalog", max_age_s=None)
                if data is None:
                    return []
            except Exception:
                logger.exception("Unexpected error downloading KEV catalog")
                data = cache.get_json("catalog", max_age_s=None)
                if data is None:
                    return []

        raw_entries = data.get("vulnerabilities", [])
        self._catalog = [self._parse_entry(entry) for entry in raw_entries]

        # Build CVE index for O(1) lookups
        self._cve_index = {entry.cve_id: entry for entry in self._catalog}
        self._loaded = True

        logger.info(
            "CISA KEV catalog loaded: %d actively exploited CVEs",
            len(self._catalog),
        )
        return self._catalog

    async def refresh(self) -> list[KEVEntry]:
        """Force re-download of the KEV catalog, bypassing the cache."""
        self._loaded = False
        self._catalog = []
        self._cve_index = {}
        return await self.fetch_catalog()

    async def is_known_exploited(self, cve_id: str) -> bool:
        """Check whether a CVE is in the CISA KEV catalog.

        Automatically fetches the catalog if not yet loaded.

        Args:
            cve_id: CVE identifier (e.g. ``"CVE-2021-44228"``).

        Returns:
            ``True`` if the CVE is listed as actively exploited.
        """
        if not self._loaded:
            await self.fetch_catalog()

        return cve_id.upper() in self._cve_index

    async def get_entry(self, cve_id: str) -> KEVEntry | None:
        """Get the full KEV entry for a CVE, or ``None`` if not listed.

        Args:
            cve_id: CVE identifier.
        """
        if not self._loaded:
            await self.fetch_catalog()

        return self._cve_index.get(cve_id.upper())

    async def search(self, keyword: str) -> list[KEVEntry]:
        """Search the KEV catalog by keyword (case-insensitive).

        Searches across vendor, product, name, and description fields.

        Args:
            keyword: Search term.

        Returns:
            Matching KEV entries. Empty list on no match or network failure.
        """
        if not self._loaded:
            await self.fetch_catalog()

        keyword_lower = keyword.lower()
        return [
            entry
            for entry in self._catalog
            if keyword_lower in entry.vendor.lower()
            or keyword_lower in entry.product.lower()
            or keyword_lower in entry.name.lower()
            or keyword_lower in entry.description.lower()
            or keyword_lower in entry.cve_id.lower()
        ]

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    def _parse_entry(self, raw: dict[str, Any]) -> KEVEntry:
        """Parse a raw JSON entry from the KEV catalog.

        The KEV JSON schema uses camelCase keys:
        ``cveID``, ``vendorProject``, ``product``,
        ``vulnerabilityName``, ``shortDescription``,
        ``dateAdded``, ``dueDate``, ``requiredAction``,
        ``knownRansomwareCampaignUse``, ``notes``.
        """
        # knownRansomwareCampaignUse is "Known" or "Unknown"
        ransomware_str = raw.get("knownRansomwareCampaignUse", "Unknown")
        known_ransomware = ransomware_str.lower() == "known"

        return KEVEntry(
            cve_id=raw.get("cveID", ""),
            vendor=raw.get("vendorProject", ""),
            product=raw.get("product", ""),
            name=raw.get("vulnerabilityName", ""),
            description=raw.get("shortDescription", ""),
            date_added=raw.get("dateAdded", ""),
            due_date=raw.get("dueDate", ""),
            required_action=raw.get("requiredAction", ""),
            known_ransomware=known_ransomware,
            notes=raw.get("notes", ""),
        )
