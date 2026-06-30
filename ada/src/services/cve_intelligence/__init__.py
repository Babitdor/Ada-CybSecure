"""CVE Intelligence package for Shannon.

Mirrors apps/worker/src/services/cve-intelligence/

Provides unified access to vulnerability intelligence sources:

- **NVDClient** — NVD (National Vulnerability Database) REST API v2.0
- **ExploitDBClient** — ExploitDB public exploit search
- **MitreAttackClient** — MITRE ATT&CK framework technique data
- **CISAKEVClient** — CISA Known Exploited Vulnerabilities catalog
- **CVEMatcher** — Orchestrates all sources to match service fingerprints to CVEs

Usage::

    from ada.src.services.cve_intelligence import CVEMatcher, NVDClient

    async with CVEMatcher() as matcher:
        vulns = await matcher.match_service(service_node)
"""

from ada.src.services.cve_intelligence.cisa_kev import CISAKEVClient, KEVEntry
from ada.src.services.cve_intelligence.cve_matcher import CVEMatcher
from ada.src.services.cve_intelligence.exploitability import ExploitabilityAnalyzer
from ada.src.services.cve_intelligence.exploitdb_client import (
    ExploitDBClient,
    ExploitDBEntry,
)
from ada.src.services.cve_intelligence.mitre_attack import (
    MitreAttackClient,
    MitreTechnique,
)
from ada.src.services.cve_intelligence.nvd_client import NVDClient, NVDVulnerability

__all__ = [
    # Clients
    "NVDClient",
    "ExploitDBClient",
    "MitreAttackClient",
    "CISAKEVClient",
    # Matcher
    "CVEMatcher",
    # Exploitability
    "ExploitabilityAnalyzer",
    # Data types
    "NVDVulnerability",
    "ExploitDBEntry",
    "MitreTechnique",
    "KEVEntry",
]
