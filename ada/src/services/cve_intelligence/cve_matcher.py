"""CVE-to-service matching engine.

Mirrors apps/worker/src/services/cve-intelligence/cve-matcher.ts

The central integration piece of the CVE Intelligence system. Given a service
fingerprint discovered during reconnaissance (e.g. ``Apache/2.4.49``), this
module queries the NVD for matching CVEs, checks ExploitDB for public exploit
availability, and flags entries found in the CISA KEV catalog (actively
exploited in the wild).

The output is a list of ``Vulnerability`` objects compatible with Shannon's
attack graph, ready for downstream exploitation planning.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import TYPE_CHECKING, Any

from ada.src.services.cve_intelligence.cisa_kev import CISAKEVClient
from ada.src.services.cve_intelligence.exploitability import ExploitabilityAnalyzer
from ada.src.services.cve_intelligence.exploitdb_client import ExploitDBClient
from ada.src.services.cve_intelligence.nvd_client import NVDClient, NVDVulnerability

if TYPE_CHECKING:
    # These types will be defined in ada.src.types.graph; use forward refs
    # to avoid hard import failures while the graph module is still WIP.
    from ada.src.types.graph import HostNode, ServiceNode, Vulnerability

logger = logging.getLogger(__name__)

__all__ = ["CVEMatcher"]

_VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _norm_severity(severity: str | None) -> str:
    """Coerce an NVD severity into the graph's Severity literal.

    NVD emits ``none``/``unknown`` for unscored CVEs — map those to ``info``.
    """
    s = (severity or "").lower().strip()
    return s if s in _VALID_SEVERITIES else "info"

# ---------------------------------------------------------------------------
# Well-known service-name → CPE vendor:product mappings
# ---------------------------------------------------------------------------
_SERVICE_TO_CPE: dict[str, tuple[str, str]] = {
    # Web servers
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),
    "iis": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "caddy": ("caddyserver", "caddy"),
    # Application servers / frameworks
    "tomcat": ("apache", "tomcat"),
    "jetty": ("eclipse", "jetty"),
    "node": ("nodejs", "node.js"),
    "express": ("expressjs", "express"),
    "flask": ("palletsprojects", "flask"),
    "django": ("djangoproject", "django"),
    "rails": ("rubyonrails", "rails"),
    # Databases
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "mongodb": ("mongodb", "mongodb"),
    "redis": ("redis", "redis"),
    "mssql": ("microsoft", "sql_server"),
    "sql server": ("microsoft", "sql_server"),
    # SSH / FTP
    "openssh": ("openbsd", "openssh"),
    "ssh": ("openbsd", "openssh"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pureftpd": ("pureftpd", "pure-ftpd"),
    # Mail
    "postfix": ("postfix", "postfix"),
    "exim": ("exim", "exim"),
    "dovecot": ("dovecot", "dovecot"),
    "sendmail": ("sendmail", "sendmail"),
    # Other
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "joomla": ("joomla", "joomla\\!"),
    "drupal": ("drupal", "drupal"),
    "log4j": ("apache", "log4j"),
    "spring": ("vmware", "spring_framework"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "confluence": ("atlassian", "confluence_server"),
    "jira": ("atlassian", "jira"),
    "samba": ("samba", "samba"),
    "bind": ("isc", "bind"),
    "squid": ("squid-cache", "squid"),
    "haproxy": ("haproxy", "haproxy"),
}

# Regex to extract service name and version from common banner patterns
_BANNER_PATTERNS = [
    # "Apache/2.4.49" or "nginx/1.21.3"
    re.compile(r"^(?P<name>[\w.+-]+)/(?P<version>[\d]+(?:\.[\d]+)*)"),
    # "OpenSSH_8.4p1" or "OpenSSH_8.9"
    re.compile(r"^(?P<name>OpenSSH)[_\s](?P<version>[\d]+(?:\.[\d]+)*)"),
    # "Microsoft-IIS/10.0"
    re.compile(r"^Microsoft-(?P<name>IIS)/(?P<version>[\d]+(?:\.[\d]+)*)"),
    # Generic "ProductName version" pattern
    re.compile(r"^(?P<name>[A-Za-z][\w.+-]*)\s+(?P<version>[\d]+(?:\.[\d]+)+)"),
]


class CVEMatcher:
    """Matches discovered service versions to known CVEs.

    Given a service fingerprint (e.g. ``Apache/2.4.49``), this class:

    1. Constructs a CPE 2.3 name from the service banner.
    2. Queries the NVD for CVEs matching that CPE or keyword.
    3. Checks ExploitDB for publicly available exploit code.
    4. Flags CVEs present in the CISA KEV catalog (actively exploited).

    All three data sources are queried concurrently for speed. Network
    failures in any single source are handled gracefully — partial results
    are still returned.

    Example::

        matcher = CVEMatcher()
        # Assuming `service` is a ServiceNode from the attack graph
        vulns = await matcher.match_service(service)
        for v in vulns:
            print(f"{v.cve_id}: {v.severity} — exploits={v.has_public_exploit}")
    """

    def __init__(
        self,
        nvd: NVDClient | None = None,
        exploitdb: ExploitDBClient | None = None,
        kev: CISAKEVClient | None = None,
        exploitability: ExploitabilityAnalyzer | None = None,
    ) -> None:
        self._nvd = nvd or NVDClient()
        self._exploitdb = exploitdb or ExploitDBClient()
        self._kev = kev or CISAKEVClient()
        self._exploitability = exploitability or ExploitabilityAnalyzer()
        self._owns_clients = (nvd is None, exploitdb is None, kev is None)

    async def close(self) -> None:
        """Close any clients that this matcher created internally."""
        owns_nvd, owns_exploitdb, owns_kev = self._owns_clients
        closers = []
        if owns_nvd:
            closers.append(self._nvd.close())
        if owns_exploitdb:
            closers.append(self._exploitdb.close())
        if owns_kev:
            closers.append(self._kev.close())
        if closers:
            await asyncio.gather(*closers, return_exceptions=True)

    async def __aenter__(self) -> "CVEMatcher":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    # ------------------------------------------------------------------
    # Public matching API
    # ------------------------------------------------------------------

    async def match_service(self, service: "ServiceNode") -> list["Vulnerability"]:
        """Match a single service to known CVEs.

        Constructs a search query from the service's name, version, and banner,
        then queries NVD (by CPE and keyword), ExploitDB, and CISA KEV
        concurrently.

        Args:
            service: A ``ServiceNode`` from the attack graph.

        Returns:
            List of ``Vulnerability`` objects enriched with CVE data.
        """

        # Build search queries
        cpe_query = self._build_cpe_query(service)
        keyword = self._build_keyword(service)

        if not cpe_query and not keyword:
            logger.debug(
                "Cannot build CVE query for service %s — insufficient info",
                getattr(service, "name", "unknown"),
            )
            return []

        logger.info(
            "Matching service %s (cpe=%s, keyword=%s)",
            getattr(service, "name", "unknown"),
            cpe_query or "none",
            keyword or "none",
        )

        # Query NVD by CPE and keyword concurrently
        nvd_tasks: list[asyncio.Task[list[NVDVulnerability]]] = []
        if cpe_query:
            nvd_tasks.append(asyncio.create_task(self._nvd.search_by_cpe(cpe_query)))
        if keyword:
            nvd_tasks.append(asyncio.create_task(self._nvd.search_by_keyword(keyword)))

        nvd_results_lists = await asyncio.gather(*nvd_tasks, return_exceptions=True)

        # Flatten and deduplicate NVD results
        seen_cves: set[str] = set()
        nvd_vulns: list[NVDVulnerability] = []
        for result in nvd_results_lists:
            if isinstance(result, Exception):
                logger.warning("NVD query failed: %s", result)
                continue
            for vuln in result:
                if vuln.cve_id not in seen_cves:
                    seen_cves.add(vuln.cve_id)
                    nvd_vulns.append(vuln)

        # Convert to Vulnerability objects, enriching with ExploitDB + KEV
        host = getattr(service, "host", "")
        service_name = getattr(service, "name", None)

        enrich_tasks = [
            asyncio.create_task(
                self._enrich_nvd_vuln(nvd_vuln, host, service_name)
            )
            for nvd_vuln in nvd_vulns
        ]

        if not enrich_tasks:
            return []

        enriched = await asyncio.gather(*enrich_tasks, return_exceptions=True)

        vulnerabilities: list[Vulnerability] = []
        for result in enriched:
            if isinstance(result, Exception):
                logger.warning("Enrichment failed: %s", result)
                continue
            vulnerabilities.append(result)

        # Apply exploitability analysis to each vulnerability.
        for vuln in vulnerabilities:
            cve_id = getattr(vuln, "cve", None) or getattr(vuln, "cve_id", None)
            if cve_id and "exploitability" not in vuln.metadata:
                try:
                    analysis = self._exploitability.assess_exploitability(
                        cve_id=cve_id,
                        description=getattr(vuln, "description", ""),
                        cvss_data={
                            "base_score": getattr(vuln, "cvss_score", None),
                            "base_severity": getattr(vuln, "severity", None),
                        },
                    )
                    vuln.metadata["exploitability"] = analysis
                except Exception as exc:
                    logger.debug(
                        "Exploitability analysis failed for %s: %s", cve_id, exc
                    )

        logger.info(
            "Found %d CVEs for service %s",
            len(vulnerabilities),
            getattr(service, "name", "unknown"),
        )
        return vulnerabilities

    async def match_host(self, host: "HostNode") -> list["Vulnerability"]:
        """Match all services on a host to known CVEs.

        Iterates through each ``ServiceNode`` on the host and aggregates
        results.

        Args:
            host: A ``HostNode`` from the attack graph.

        Returns:
            Aggregated, deduplicated list of vulnerabilities across all services.
        """
        services = getattr(host, "services", [])
        if not services:
            logger.debug("Host %s has no services to match", getattr(host, "ip", "?"))
            return []

        tasks = [
            asyncio.create_task(self.match_service(svc)) for svc in services
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Deduplicate across services
        seen: set[str] = set()
        all_vulns: list["Vulnerability"] = []
        for result in results:
            if isinstance(result, Exception):
                logger.warning("Service match failed: %s", result)
                continue
            for vuln in result:
                cve_id = getattr(vuln, "cve_id", "")
                if cve_id and cve_id not in seen:
                    seen.add(cve_id)
                    all_vulns.append(vuln)

        return all_vulns

    async def enrich_vulnerability(self, vuln: "Vulnerability") -> "Vulnerability":
        """Enrich an existing vulnerability with CVE data, exploit info, KEV status.

        Useful when you already have a ``Vulnerability`` (e.g. from a scanner)
        and want to augment it with intelligence from NVD, ExploitDB, and CISA.

        Args:
            vuln: An existing ``Vulnerability`` object with at least ``cve_id`` set.

        Returns:
            The enriched vulnerability (mutated in place *and* returned).
        """
        cve_id = getattr(vuln, "cve", None)
        if not cve_id:
            logger.debug("Cannot enrich vulnerability without CVE ID")
            return vuln

        # Fetch NVD, ExploitDB, and KEV data concurrently
        nvd_task = asyncio.create_task(self._nvd.get_cve(cve_id))
        exploit_task = asyncio.create_task(self._exploitdb.search_by_cve(cve_id))
        kev_task = asyncio.create_task(self._kev.is_known_exploited(cve_id))

        nvd_result, exploit_result, kev_result = await asyncio.gather(
            nvd_task, exploit_task, kev_task, return_exceptions=True
        )

        # Apply NVD data
        if isinstance(nvd_result, NVDVulnerability):
            if not getattr(vuln, "description", None):
                vuln.description = nvd_result.description
            if nvd_result.cvss_v3_score is not None:
                vuln.cvss_score = nvd_result.cvss_v3_score
            vuln.cvss_vector = nvd_result.cvss_v3_vector or vuln.cvss_vector
            vuln.severity = _norm_severity(nvd_result.severity)
            vuln.references = nvd_result.references
            if not vuln.cwe and nvd_result.weaknesses:
                vuln.cwe = nvd_result.weaknesses[0]

        # Apply ExploitDB data
        if isinstance(exploit_result, list) and exploit_result:
            refs = [e.source_url for e in exploit_result if e.source_url]
            vuln.exploit_available = True
            vuln.exploitable = True
            if refs:
                vuln.exploit_reference = refs[0]
                vuln.metadata["exploit_references"] = refs

        # Apply KEV data
        if isinstance(kev_result, bool):
            vuln.in_kev = kev_result

        # Apply exploitability analysis.
        try:
            cvss_data = None
            if nvd_result is not None:
                cvss_data = {
                    "base_score": getattr(nvd_result, "cvss_v3_score", None),
                    "base_severity": getattr(nvd_result, "severity", None),
                    "exploitability_score": getattr(
                        nvd_result, "cvss_v3_exploitability_score", None
                    ),
                    "attack_vector": getattr(nvd_result, "attack_vector", None),
                    "attack_complexity": getattr(nvd_result, "attack_complexity", None),
                    "privileges_required": getattr(
                        nvd_result, "privileges_required", None
                    ),
                    "user_interaction": getattr(nvd_result, "user_interaction", None),
                }
            analysis = self._exploitability.assess_exploitability(
                cve_id=cve_id,
                description=getattr(vuln, "description", ""),
                cvss_data=cvss_data,
            )
            vuln.metadata["exploitability"] = analysis
            if analysis.get("template"):
                vuln.metadata["exploit_template"] = analysis["template"]
        except Exception as exc:
            logger.debug("Exploitability analysis failed for %s: %s", cve_id, exc)

        return vuln

    # ------------------------------------------------------------------
    # CPE construction
    # ------------------------------------------------------------------

    def _build_cpe_query(self, service: "ServiceNode") -> str | None:
        """Build a CPE 2.3 name from service information.

        Attempts to map the service name/banner to a well-known CPE vendor
        and product, then constructs a CPE string with the detected version.

        CPE 2.3 format::

            cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*

        Returns:
            CPE string, or ``None`` if the service can't be mapped.
        """
        service_name = getattr(service, "name", "") or ""
        version = getattr(service, "version", "") or ""
        banner = getattr(service, "banner", "") or ""

        # Try to extract from banner first
        if banner:
            parsed = self._parse_banner(banner)
            if parsed:
                name, ver = parsed
                service_name = service_name or name
                version = version or ver

        if not service_name:
            return None

        # Look up in the service-to-CPE mapping
        name_lower = service_name.lower().strip()
        cpe_match = _SERVICE_TO_CPE.get(name_lower)
        if not cpe_match:
            # Try partial matching — "Apache HTTP Server" → "apache"
            for key, value in _SERVICE_TO_CPE.items():
                if key in name_lower or name_lower in key:
                    cpe_match = value
                    break

        if not cpe_match:
            logger.debug("No CPE mapping for service %r", service_name)
            return None

        vendor, product = cpe_match
        ver = version.strip() if version else "*"

        # part=a (application) is the most common for services
        return f"cpe:2.3:a:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"

    def _build_keyword(self, service: "ServiceNode") -> str | None:
        """Build a keyword search string from service information.

        Falls back to this when CPE matching isn't possible or as a supplement.
        """
        service_name = getattr(service, "name", "") or ""
        version = getattr(service, "version", "") or ""
        banner = getattr(service, "banner", "") or ""

        # Try banner parsing
        if banner and not service_name:
            parsed = self._parse_banner(banner)
            if parsed:
                service_name, version = parsed

        if not service_name:
            return None

        parts = [service_name.strip()]
        if version:
            parts.append(version.strip())

        return " ".join(parts)

    @staticmethod
    def _parse_banner(banner: str) -> tuple[str, str] | None:
        """Extract service name and version from a banner string.

        Handles common formats like ``Apache/2.4.49``, ``OpenSSH_8.4p1``,
        ``Microsoft-IIS/10.0``, etc.
        """
        for pattern in _BANNER_PATTERNS:
            match = pattern.match(banner.strip())
            if match:
                return match.group("name"), match.group("version")
        return None

    # ------------------------------------------------------------------
    # Internal enrichment
    # ------------------------------------------------------------------

    async def _enrich_nvd_vuln(
        self,
        nvd_vuln: NVDVulnerability,
        host: str,
        service: str | None,
    ) -> "Vulnerability":
        """Convert an NVD vulnerability to our Vulnerability type and enrich.

        Concurrently checks ExploitDB and CISA KEV for additional context.
        """
        # Check ExploitDB and KEV concurrently
        exploit_task = asyncio.create_task(
            self._exploitdb.search_by_cve(nvd_vuln.cve_id)
        )
        kev_task = asyncio.create_task(
            self._kev.is_known_exploited(nvd_vuln.cve_id)
        )

        exploit_results, kev_status = await asyncio.gather(
            exploit_task, kev_task, return_exceptions=True
        )

        has_public_exploit = False
        exploit_refs: list[str] = []
        if isinstance(exploit_results, list) and exploit_results:
            has_public_exploit = True
            exploit_refs = [e.source_url for e in exploit_results if e.source_url]

        in_kev = isinstance(kev_status, bool) and kev_status

        return self._nvd_to_vulnerability(
            nvd_vuln,
            host=host,
            service=service,
            has_public_exploit=has_public_exploit,
            exploit_references=exploit_refs,
            in_kev=in_kev,
        )

    @staticmethod
    def _nvd_to_vulnerability(
        nvd_vuln: NVDVulnerability,
        host: str,
        service: str | None,
        has_public_exploit: bool = False,
        exploit_references: list[str] | None = None,
        in_kev: bool = False,
    ) -> "Vulnerability":
        """Convert an ``NVDVulnerability`` to our internal ``Vulnerability`` type.

        Maps onto the real :class:`ada.src.types.graph.Vulnerability` fields;
        extra NVD detail (CPEs, sub-scores, publish date, all CWEs) is kept in
        ``metadata`` so nothing is lost while staying schema-compatible.
        """
        from ada.src.types.graph import Vulnerability

        exploit_references = exploit_references or []
        return Vulnerability(
            cve=nvd_vuln.cve_id,
            title=f"{nvd_vuln.cve_id}: {nvd_vuln.description[:120]}",
            description=nvd_vuln.description,
            severity=_norm_severity(nvd_vuln.severity),
            cvss_score=nvd_vuln.cvss_v3_score or nvd_vuln.cvss_v2_score,
            cvss_vector=nvd_vuln.cvss_v3_vector,
            host=host,
            service=service,
            references=nvd_vuln.references,
            cwe=nvd_vuln.weaknesses[0] if nvd_vuln.weaknesses else None,
            exploitable=has_public_exploit,
            exploit_available=has_public_exploit,
            exploit_reference=exploit_references[0] if exploit_references else None,
            in_kev=in_kev,
            discovered_by="cve-matcher",
            metadata={
                "affected_products": nvd_vuln.affected_products,
                "published": nvd_vuln.published,
                "all_weaknesses": nvd_vuln.weaknesses,
                "exploitability_score": nvd_vuln.exploitability_score,
                "impact_score": nvd_vuln.impact_score,
                "exploit_references": exploit_references,
            },
        )
