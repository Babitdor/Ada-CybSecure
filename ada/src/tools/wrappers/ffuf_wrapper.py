"""ffuf JSON output parser.

Mirrors apps/worker/src/tools/wrappers/ffufWrapper.ts

Parses ffuf's ``-of json`` output into structured :class:`FfufResult`
objects representing discovered endpoints.
"""

import json
import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

__all__ = ["FfufResult", "FfufWrapper"]


@dataclass
class FfufResult:
    """A single ffuf hit representing a discovered endpoint.

    Attributes:
        url: Full URL of the discovered resource.
        status: HTTP response status code.
        length: Response body length in bytes.
        words: Word count in the response body.
        lines: Line count in the response body.
        content_type: Value of the ``Content-Type`` response header.
        redirect_location: ``Location`` header value if the response
            was a redirect, otherwise ``None``.
    """

    url: str
    status: int
    length: int
    words: int
    lines: int
    content_type: str
    redirect_location: str | None = None


class FfufWrapper:
    """Parse ffuf JSON output into :class:`FfufResult` objects.

    ffuf's ``-of json`` flag writes a single JSON document with a
    ``results`` array containing one object per discovered endpoint.

    Usage::

        wrapper = FfufWrapper()
        results = await wrapper.parse_file("ffuf_output.json")
        for r in results:
            print(f"{r.status} {r.url} ({r.length} bytes)")
    """

    async def parse_json(self, json_content: str) -> list[FfufResult]:
        """Parse raw ffuf JSON output.

        Args:
            json_content: Complete ffuf JSON output as a string.

        Returns:
            List of :class:`FfufResult` for each discovered endpoint.
        """
        results: list[FfufResult] = []
        try:
            data = json.loads(json_content)
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse ffuf JSON: %s", exc)
            return results

        # ffuf wraps results in a top-level "results" key
        raw_results = data.get("results", [])
        if not isinstance(raw_results, list):
            logger.warning(
                "Expected 'results' array in ffuf output, got %s",
                type(raw_results).__name__,
            )
            return results

        for idx, entry in enumerate(raw_results):
            try:
                result = self._parse_entry(entry)
                results.append(result)
            except Exception as exc:
                logger.warning(
                    "Error parsing ffuf result at index %d: %s", idx, exc
                )

        logger.info(
            "Parsed %d endpoint(s) from ffuf output", len(results)
        )
        return results

    async def parse_file(self, json_path: str) -> list[FfufResult]:
        """Read an ffuf JSON file from disk and parse it.

        Args:
            json_path: Filesystem path to ffuf's JSON output.

        Returns:
            List of :class:`FfufResult` results.

        Raises:
            FileNotFoundError: If *json_path* does not exist.
        """
        path = Path(json_path)
        if not path.exists():
            logger.error("ffuf JSON file not found: %s", json_path)
            raise FileNotFoundError(
                f"ffuf JSON file not found: {json_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_json(content)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_entry(entry: dict) -> FfufResult:
        """Convert a single ffuf result object into an :class:`FfufResult`."""
        # ffuf uses 'url' or 'input' + 'position' depending on version
        url = entry.get("url", "")

        # Redirect location lives in the 'redirectlocation' key
        redirect = entry.get("redirectlocation", None)
        if redirect == "":
            redirect = None

        return FfufResult(
            url=url,
            status=int(entry.get("status", 0)),
            length=int(entry.get("length", 0)),
            words=int(entry.get("words", 0)),
            lines=int(entry.get("lines", 0)),
            content_type=entry.get("content-type", entry.get("contenttype", "")),
            redirect_location=redirect,
        )
