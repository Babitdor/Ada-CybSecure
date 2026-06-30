"""MITRE ATT&CK framework data client.

Mirrors apps/worker/src/services/cve-intelligence/mitre-attack.ts

Loads the ATT&CK Enterprise matrix from the official MITRE CTI STIX repository
(JSON bundles on GitHub). Provides lookup by technique ID, keyword search,
tactic filtering, and platform filtering. The STIX data is loaded once and
cached in-memory for fast repeated access.
"""

import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

__all__ = ["MitreAttackClient", "MitreTechnique"]


@dataclass
class MitreTechnique:
    """A single MITRE ATT&CK technique or sub-technique.

    Attributes:
        technique_id: ATT&CK ID (e.g. ``T1003``, ``T1003.001``).
        name: Human-readable name.
        tactic: Primary tactic phase (e.g. ``credential-access``).
        description: Full technique description (Markdown).
        platforms: Applicable platforms (``Windows``, ``Linux``, ``macOS``).
        data_sources: Data sources useful for detection.
        detection: Detection guidance text.
        mitigations: Associated mitigation names/IDs.
        url: ATT&CK website URL for this technique.
    """

    technique_id: str  # T1003.001
    name: str
    tactic: str  # credential-access, initial-access, etc.
    description: str
    platforms: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)
    detection: str = ""
    mitigations: list[str] = field(default_factory=list)
    url: str = ""


class MitreAttackClient:
    """Client for MITRE ATT&CK framework data.

    Loads ATT&CK data from the MITRE CTI STIX repository (JSON bundles hosted
    on GitHub). The full Enterprise ATT&CK matrix (~15 MB JSON) is downloaded
    once and cached in memory.

    Example::

        client = MitreAttackClient()
        await client.load_enterprise()
        tech = client.get_technique("T1003.001")
        if tech:
            print(f"{tech.name} — {tech.tactic}")
    """

    ENTERPRISE_URL = (
        "https://raw.githubusercontent.com/mitre/cti/master/"
        "enterprise-attack/enterprise-attack.json"
    )
    ATT_CK_BASE_URL = "https://attack.mitre.org/techniques"

    # Disk-cache TTL — the ATT&CK matrix changes a few times per year.
    _CACHE_TTL_S = 24 * 3600

    def __init__(self) -> None:
        self._techniques: dict[str, MitreTechnique] = {}
        self._loaded = False
        # STIX relationship cache: source_ref → list of target names
        self._mitigations_map: dict[str, list[str]] = {}

    # ------------------------------------------------------------------
    # Data loading
    # ------------------------------------------------------------------

    async def load_enterprise(self) -> None:
        """Download and parse the Enterprise ATT&CK STIX bundle.

        Idempotent — calling multiple times is safe (subsequent calls are no-ops).
        """
        if self._loaded:
            logger.debug("ATT&CK Enterprise matrix already loaded, skipping")
            return

        # The Enterprise bundle is ~15 MB and changes infrequently — cache it
        # on disk so we don't re-download it on every lookup.
        from ada.src.services.cache import DiskCache
        from ada.src.services.cve_intelligence._http import get_json_with_retries

        cache = DiskCache("mitre")
        bundle = cache.get_json("enterprise", max_age_s=self._CACHE_TTL_S)

        if bundle is None:
            logger.info("Downloading MITRE ATT&CK Enterprise matrix...")
            try:
                async with httpx.AsyncClient(
                    timeout=httpx.Timeout(60.0, connect=15.0),
                    follow_redirects=True,
                ) as client:
                    bundle = await get_json_with_retries(client, self.ENTERPRISE_URL)
                cache.set_json("enterprise", bundle)
            except httpx.HTTPStatusError as exc:
                logger.error(
                    "Failed to download ATT&CK data: HTTP %d", exc.response.status_code
                )
                bundle = cache.get_json("enterprise", max_age_s=None)
                if bundle is None:
                    return
            except (httpx.TimeoutException, httpx.ConnectError):
                logger.error("ATT&CK download timed out or host unreachable")
                bundle = cache.get_json("enterprise", max_age_s=None)
                if bundle is None:
                    return
            except Exception:
                logger.exception("Unexpected error downloading ATT&CK data")
                bundle = cache.get_json("enterprise", max_age_s=None)
                if bundle is None:
                    return

        objects: list[dict[str, Any]] = bundle.get("objects", [])
        logger.info("Parsing %d STIX objects...", len(objects))

        # First pass: index all objects by STIX ID for relationship resolution
        stix_index: dict[str, dict[str, Any]] = {}
        for obj in objects:
            stix_id = obj.get("id", "")
            if stix_id:
                stix_index[stix_id] = obj

        # Second pass: build mitigation relationships
        # Relationships of type "mitigates" link course-of-action → attack-pattern
        for obj in objects:
            if obj.get("type") != "relationship":
                continue
            if obj.get("relationship_type") != "mitigates":
                continue
            if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
                continue

            target_ref = obj.get("target_ref", "")
            source_ref = obj.get("source_ref", "")
            source_obj = stix_index.get(source_ref, {})
            mitigation_name = source_obj.get("name", source_ref)

            self._mitigations_map.setdefault(target_ref, []).append(mitigation_name)

        # Third pass: parse attack-pattern objects into MitreTechnique
        for obj in objects:
            technique = self._parse_stix_object(obj)
            if technique:
                self._techniques[technique.technique_id] = technique

        self._loaded = True
        logger.info(
            "ATT&CK Enterprise loaded: %d techniques", len(self._techniques)
        )

    # ------------------------------------------------------------------
    # Lookup API
    # ------------------------------------------------------------------

    def get_technique(self, technique_id: str) -> MitreTechnique | None:
        """Look up a single technique by its ATT&CK ID.

        Args:
            technique_id: e.g. ``"T1003"`` or ``"T1003.001"``.

        Returns:
            The matching technique, or ``None`` if not found.
        """
        return self._techniques.get(technique_id.upper())

    def search_techniques(self, keyword: str) -> list[MitreTechnique]:
        """Search techniques by keyword (case-insensitive).

        Searches the technique name and description.
        """
        keyword_lower = keyword.lower()
        return [
            t
            for t in self._techniques.values()
            if keyword_lower in t.name.lower()
            or keyword_lower in t.description.lower()
        ]

    def get_by_tactic(self, tactic: str) -> list[MitreTechnique]:
        """Return all techniques belonging to a given tactic phase.

        Args:
            tactic: Tactic name, e.g. ``"initial-access"``, ``"persistence"``.
                    Matched case-insensitively.
        """
        tactic_lower = tactic.lower().replace(" ", "-")
        return [
            t
            for t in self._techniques.values()
            if t.tactic.lower() == tactic_lower
        ]

    def get_by_platform(self, platform: str) -> list[MitreTechnique]:
        """Return all techniques applicable to a given platform.

        Args:
            platform: Platform name (e.g. ``"Windows"``, ``"Linux"``).
        """
        platform_lower = platform.lower()
        return [
            t
            for t in self._techniques.values()
            if any(p.lower() == platform_lower for p in t.platforms)
        ]

    # ------------------------------------------------------------------
    # STIX parsing
    # ------------------------------------------------------------------

    def _parse_stix_object(self, stix_obj: dict[str, Any]) -> MitreTechnique | None:
        """Parse a STIX ``attack-pattern`` object into a ``MitreTechnique``.

        Returns ``None`` for non-technique objects, revoked, or deprecated entries.
        """
        if stix_obj.get("type") != "attack-pattern":
            return None

        # Skip revoked / deprecated
        if stix_obj.get("revoked", False) or stix_obj.get("x_mitre_deprecated", False):
            return None

        # Extract ATT&CK ID from external_references
        technique_id = ""
        url = ""
        for ref in stix_obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                url = ref.get("url", "")
                break

        if not technique_id:
            return None

        name: str = stix_obj.get("name", "")
        description: str = stix_obj.get("description", "")

        # Tactic: extracted from kill_chain_phases
        tactic = ""
        kill_chain = stix_obj.get("kill_chain_phases", [])
        for phase in kill_chain:
            if phase.get("kill_chain_name") == "mitre-attack":
                tactic = phase.get("phase_name", "")
                break  # Use the first tactic as the primary one

        # Platforms
        platforms: list[str] = stix_obj.get("x_mitre_platforms", [])

        # Data sources
        data_sources: list[str] = stix_obj.get("x_mitre_data_sources", [])

        # Detection
        detection: str = stix_obj.get("x_mitre_detection", "")

        # Mitigations from the relationship cache
        stix_id = stix_obj.get("id", "")
        mitigations = self._mitigations_map.get(stix_id, [])

        return MitreTechnique(
            technique_id=technique_id.upper(),
            name=name,
            tactic=tactic,
            description=description,
            platforms=platforms,
            data_sources=data_sources,
            detection=detection,
            mitigations=mitigations,
            url=url,
        )
