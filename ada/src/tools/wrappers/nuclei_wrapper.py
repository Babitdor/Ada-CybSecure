"""Nuclei JSONL output parser.

Mirrors apps/worker/src/tools/wrappers/nucleiWrapper.ts

Parses Nuclei's ``-jsonl`` output into :class:`Vulnerability` objects.
Each line of Nuclei JSONL is a standalone JSON finding from a matched
template.
"""

import json
import logging
import uuid
from pathlib import Path

from ada.src.types.graph import Vulnerability

logger = logging.getLogger(__name__)

__all__ = ["NucleiWrapper"]

# Mapping from Nuclei's severity strings to Shannon's canonical values.
_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "unknown": "info",
}


class NucleiWrapper:
    """Parse Nuclei JSONL output into vulnerability findings.

    Nuclei emits one JSON object per line (JSONL) when invoked with
    ``-jsonl``.  Each object describes a single template match.

    Usage::

        wrapper = NucleiWrapper()
        vulns = await wrapper.parse_file("nuclei_output.jsonl")
    """

    async def parse_jsonl(self, jsonl_content: str) -> list[Vulnerability]:
        """Parse a raw JSONL string into a list of :class:`Vulnerability`.

        Args:
            jsonl_content: Nuclei output with one JSON object per line.

        Returns:
            List of parsed vulnerability findings.
        """
        vulns: list[Vulnerability] = []
        for line_no, line in enumerate(jsonl_content.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                finding = json.loads(line)
                vuln = self._parse_finding(finding)
                vulns.append(vuln)
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Skipping malformed JSON on line %d: %s", line_no, exc
                )
            except Exception as exc:
                logger.warning(
                    "Error parsing Nuclei finding on line %d: %s",
                    line_no,
                    exc,
                )
        logger.info("Parsed %d vulnerability finding(s) from Nuclei", len(vulns))
        return vulns

    async def parse_file(self, jsonl_path: str) -> list[Vulnerability]:
        """Read a Nuclei JSONL file from disk and parse it.

        Args:
            jsonl_path: Filesystem path to the JSONL output file.

        Returns:
            List of parsed vulnerability findings.

        Raises:
            FileNotFoundError: If *jsonl_path* does not exist.
        """
        path = Path(jsonl_path)
        if not path.exists():
            logger.error("Nuclei JSONL file not found: %s", jsonl_path)
            raise FileNotFoundError(
                f"Nuclei JSONL file not found: {jsonl_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_jsonl(content)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_finding(self, finding: dict) -> Vulnerability:
        """Convert a single Nuclei JSON finding into a :class:`Vulnerability`."""
        info = finding.get("info", {})
        template_id = finding.get("template-id", finding.get("templateID", ""))
        matched_at = finding.get("matched-at", finding.get("matched", ""))

        # Build a stable ID from template-id; fall back to UUID
        vuln_id = template_id if template_id else str(uuid.uuid4())

        severity = self._map_severity(
            info.get("severity", "unknown")
        )

        # Extract host / URL from matched-at
        host = finding.get("host", "")
        url = matched_at if matched_at else ""
        port = finding.get("port", None)

        # References
        references: list[str] = info.get("reference", [])
        if isinstance(references, str):
            references = [references]

        # Tags
        tags: list[str] = info.get("tags", [])
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]

        return Vulnerability(
            id=vuln_id,
            title=info.get("name", template_id),
            severity=severity,
            description=info.get("description", ""),
            host=host,
            port=int(port) if port is not None else None,
            url=url,
            evidence=finding.get("extracted-results", finding.get("matcher-name", "")),
            remediation=info.get("remediation", ""),
            references=references,
            tags=tags,
            metadata={
                "template_id": template_id,
                "matcher_name": finding.get("matcher-name", ""),
                "type": finding.get("type", ""),
                "curl_command": finding.get("curl-command", ""),
            },
        )

    def _map_severity(self, severity: str) -> str:
        """Map Nuclei's severity label to Shannon's canonical severity.

        Args:
            severity: Raw severity string from Nuclei output.

        Returns:
            One of ``'critical'``, ``'high'``, ``'medium'``, ``'low'``,
            or ``'info'``.
        """
        return _SEVERITY_MAP.get(severity.lower().strip(), "info")
