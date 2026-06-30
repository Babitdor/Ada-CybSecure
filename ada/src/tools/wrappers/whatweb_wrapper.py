"""WhatWeb JSON output parser.

Mirrors apps/worker/src/tools/wrappers/whatwebWrapper.ts

Parses WhatWeb's ``--log-json`` output into structured
:class:`TechnologyFingerprint` results that capture detected web
technologies, versions, and server headers.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

__all__ = ["TechnologyFingerprint", "WhatWebWrapper"]


@dataclass
class TechnologyFingerprint:
    """Detection result for a single target URL.

    Attributes:
        url: The scanned URL.
        technologies: List of detected technology dicts, each with
            ``name``, ``version`` (may be empty), and ``confidence``
            (0-100) keys.
        headers: HTTP response headers observed.
        status_code: HTTP status code returned by the target.
    """

    url: str
    technologies: list[dict] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    status_code: int = 0


class WhatWebWrapper:
    """Parse WhatWeb JSON output into technology fingerprints.

    WhatWeb's ``--log-json`` flag produces one JSON object per line,
    each describing the technologies detected on a target URL.

    Usage::

        wrapper = WhatWebWrapper()
        fingerprints = await wrapper.parse_file("whatweb.json")
        for fp in fingerprints:
            for tech in fp.technologies:
                print(f"{tech['name']} v{tech.get('version', '?')}")
    """

    async def parse_json(self, json_content: str) -> list[TechnologyFingerprint]:
        """Parse raw WhatWeb JSON output.

        WhatWeb can emit either a JSON array or newline-delimited JSON
        objects.  This method handles both formats gracefully.

        Args:
            json_content: Raw WhatWeb JSON output string.

        Returns:
            List of :class:`TechnologyFingerprint` for each scanned URL.
        """
        fingerprints: list[TechnologyFingerprint] = []

        # Try parsing as a single JSON array first
        entries: list[dict] = []
        stripped = json_content.strip()
        if stripped.startswith("["):
            try:
                entries = json.loads(stripped)
            except json.JSONDecodeError:
                entries = []

        # Fall back to line-by-line JSONL parsing
        if not entries:
            for line_no, line in enumerate(
                json_content.splitlines(), start=1
            ):
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    logger.warning(
                        "Skipping malformed WhatWeb JSON on line %d: %s",
                        line_no,
                        exc,
                    )

        for entry in entries:
            try:
                fp = self._parse_entry(entry)
                fingerprints.append(fp)
            except Exception as exc:
                logger.warning("Error parsing WhatWeb entry: %s", exc)

        logger.info(
            "Parsed %d fingerprint(s) from WhatWeb output",
            len(fingerprints),
        )
        return fingerprints

    async def parse_file(
        self, json_path: str
    ) -> list[TechnologyFingerprint]:
        """Read a WhatWeb JSON file from disk and parse it.

        Args:
            json_path: Filesystem path to WhatWeb's JSON log.

        Returns:
            List of :class:`TechnologyFingerprint` results.

        Raises:
            FileNotFoundError: If *json_path* does not exist.
        """
        path = Path(json_path)
        if not path.exists():
            logger.error("WhatWeb JSON file not found: %s", json_path)
            raise FileNotFoundError(
                f"WhatWeb JSON file not found: {json_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_json(content)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_entry(self, entry: dict) -> TechnologyFingerprint:
        """Convert a single WhatWeb JSON object into a fingerprint."""
        target = entry.get("target", "")
        status = entry.get("http_status", 0)

        # WhatWeb stores plugins as top-level keys with dict values.
        # The ``plugins`` key is the canonical location.
        plugins_raw = entry.get("plugins", {})

        technologies: list[dict] = []
        headers: dict[str, str] = {}

        for plugin_name, plugin_data in plugins_raw.items():
            # The "HTTPServer" and "X-*" header plugins contain header info
            if plugin_name.lower() in ("httpserver",):
                # Capture as a technology AND extract header info
                pass

            # Each plugin is a dict with optional 'version', 'string',
            # 'os', 'confidence' etc.
            if not isinstance(plugin_data, dict):
                continue

            version_list = plugin_data.get("version", [])
            version = version_list[0] if version_list else ""

            string_list = plugin_data.get("string", [])
            confidence = plugin_data.get("confidence", 100)

            technologies.append({
                "name": plugin_name,
                "version": version,
                "confidence": confidence,
                "details": string_list,
            })

        # Extract HTTP headers if present in the entry
        raw_headers = entry.get("headers", {})
        if isinstance(raw_headers, dict):
            headers = {
                k: (v if isinstance(v, str) else str(v))
                for k, v in raw_headers.items()
            }

        return TechnologyFingerprint(
            url=target,
            technologies=technologies,
            headers=headers,
            status_code=int(status) if status else 0,
        )
