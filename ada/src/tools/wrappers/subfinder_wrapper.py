"""Subfinder JSON output parser.

Mirrors apps/worker/src/tools/wrappers/subfinderWrapper.ts

Parses Subfinder's ``-json`` output into :class:`HostNode` objects
representing discovered subdomains.
"""

import json
import logging
from pathlib import Path

from ada.src.types.graph import HostNode

logger = logging.getLogger(__name__)

__all__ = ["SubfinderWrapper"]


class SubfinderWrapper:
    """Parse Subfinder JSON output into :class:`HostNode` objects.

    Subfinder emits one JSON object per line when invoked with ``-json``.
    Each object contains a ``host`` field with the discovered subdomain.

    Usage::

        wrapper = SubfinderWrapper()
        hosts = await wrapper.parse_file("subdomains.json")
    """

    async def parse_json(self, json_content: str) -> list[HostNode]:
        """Parse raw Subfinder JSON/JSONL output into host nodes.

        Subfinder may produce either newline-delimited JSON (one object
        per line) or plain-text lines.  This method handles both.

        Args:
            json_content: Raw Subfinder output string.

        Returns:
            List of :class:`HostNode` for each discovered subdomain.
        """
        hosts: list[HostNode] = []
        seen: set[str] = set()  # deduplicate subdomains

        for line_no, line in enumerate(json_content.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue

            try:
                data = json.loads(line)
                subdomain = data.get("host", data.get("subdomain", "")).strip()
                ip = data.get("ip", data.get("a", "")).strip()
                source = data.get("source", "")
            except json.JSONDecodeError:
                # Fall back: treat the entire line as a plain subdomain
                subdomain = line
                ip = ""
                source = ""

            if not subdomain or subdomain in seen:
                continue
            seen.add(subdomain)

            hosts.append(HostNode(
                address=ip if ip else subdomain,
                hostname=subdomain,
                status="up",
                tags=["subdomain"],
                metadata={"source": source} if source else {},
            ))

        logger.info(
            "Parsed %d unique subdomain(s) from Subfinder output", len(hosts)
        )
        return hosts

    async def parse_file(self, json_path: str) -> list[HostNode]:
        """Read a Subfinder output file from disk and parse it.

        Args:
            json_path: Filesystem path to Subfinder's JSON output.

        Returns:
            List of :class:`HostNode` for each discovered subdomain.

        Raises:
            FileNotFoundError: If *json_path* does not exist.
        """
        path = Path(json_path)
        if not path.exists():
            logger.error("Subfinder output file not found: %s", json_path)
            raise FileNotFoundError(
                f"Subfinder output file not found: {json_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_json(content)
