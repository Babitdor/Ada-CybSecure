"""Neo4j mirror of the attack graph — durable, queryable engagement memory.

The JSON :class:`~ada.src.services.knowledge_graph.AttackGraph` is the working
model; this store mirrors it into Neo4j so relationships survive across sessions
and questions like *"which hosts are affected by CVE-X?"* are answerable.

Degrades gracefully: if `neo4j` isn't installed or `ADA_NEO4J_URI` is unset /
unreachable, the store is **disabled** and all methods become no-ops.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

__all__ = ["Neo4jStore"]


class Neo4jStore:
    def __init__(
        self,
        uri: str | None = None,
        user: str | None = None,
        password: str | None = None,
    ) -> None:
        self.enabled = False
        self._driver = None
        uri = uri or os.environ.get("ADA_NEO4J_URI")
        if not uri:
            return
        try:
            from neo4j import GraphDatabase

            self._driver = GraphDatabase.driver(
                uri,
                auth=(
                    user or os.environ.get("ADA_NEO4J_USER", "neo4j"),
                    password or os.environ.get("ADA_NEO4J_PASSWORD", "neo4j"),
                ),
            )
            self._driver.verify_connectivity()
            self.enabled = True
            logger.info("Neo4j memory connected: %s", uri)
        except Exception as exc:
            logger.warning("Neo4j unavailable (%s) — graph memory disabled", exc)
            self._driver = None

    def close(self) -> None:
        if self._driver is not None:
            self._driver.close()

    # ── sync ─────────────────────────────────────────────────────────
    def sync_graph(self, graph, engagement: str) -> None:
        """Upsert hosts/services/vulns/credentials from an AttackGraph."""
        if not self.enabled:
            return
        try:
            with self._driver.session() as session:
                for host in graph.hosts.values():
                    session.execute_write(self._merge_host, engagement, host)
                for vuln in graph.vulnerabilities.values():
                    session.execute_write(self._merge_vuln, engagement, vuln)
                for cred in graph.credentials.values():
                    session.execute_write(self._merge_cred, engagement, cred)
        except Exception as exc:
            logger.warning("Neo4j sync failed: %s", exc)

    @staticmethod
    def _merge_host(tx, engagement, host) -> None:
        tx.run(
            """
            MERGE (h:Host {address:$addr, engagement:$eng})
            SET h.hostname=$hostname, h.os=$os
            """,
            addr=host.address, eng=engagement, hostname=host.hostname, os=host.os,
        )
        for svc in host.services:
            tx.run(
                """
                MATCH (h:Host {address:$addr, engagement:$eng})
                MERGE (s:Service {port:$port, proto:$proto, host:$addr, engagement:$eng})
                SET s.name=$name, s.product=$product, s.version=$version
                MERGE (h)-[:RUNS]->(s)
                """,
                addr=host.address, eng=engagement, port=svc.port, proto=svc.protocol,
                name=svc.service, product=svc.product, version=svc.version,
            )

    @staticmethod
    def _merge_vuln(tx, engagement, vuln) -> None:
        tx.run(
            """
            MERGE (v:Vulnerability {id:$id, engagement:$eng})
            SET v.cve=$cve, v.title=$title, v.severity=$severity,
                v.cvss=$cvss, v.in_kev=$kev, v.host=$host
            WITH v
            MATCH (h:Host {address:$host, engagement:$eng})
            MERGE (h)-[:HAS_VULN]->(v)
            """,
            id=vuln.id, eng=engagement, cve=vuln.cve, title=vuln.title,
            severity=vuln.severity, cvss=vuln.cvss_score, kev=vuln.in_kev, host=vuln.host,
        )

    @staticmethod
    def _merge_cred(tx, engagement, cred) -> None:
        tx.run(
            """
            MERGE (c:Credential {id:$id, engagement:$eng})
            SET c.username=$user, c.type=$type, c.host=$host
            WITH c
            MATCH (h:Host {address:$host, engagement:$eng})
            MERGE (h)-[:HAS_CRED]->(c)
            """,
            id=cred.id, eng=engagement, user=cred.username,
            type=cred.credential_type, host=cred.host,
        )

    # ── query ────────────────────────────────────────────────────────
    def hosts_by_cve(self, cve: str, engagement: str | None = None) -> list[str]:
        """Return host addresses affected by a CVE."""
        if not self.enabled:
            return []
        try:
            with self._driver.session() as session:
                result = session.run(
                    """
                    MATCH (h:Host)-[:HAS_VULN]->(v:Vulnerability)
                    WHERE v.cve = $cve
                      AND ($eng IS NULL OR h.engagement = $eng)
                    RETURN DISTINCT h.address AS addr
                    """,
                    cve=cve, eng=engagement,
                )
                return [r["addr"] for r in result]
        except Exception as exc:
            logger.warning("Neo4j query failed: %s", exc)
            return []
