"""sqlmap text output parser.

Mirrors apps/worker/src/tools/wrappers/sqlmapWrapper.ts

Parses sqlmap's console / log output into structured
:class:`SqlmapFinding` objects and converts them to Shannon's
:class:`Vulnerability` graph type.
"""

import logging
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from ada.src.types.graph import Vulnerability

logger = logging.getLogger(__name__)

__all__ = ["SqlmapFinding", "SqlmapWrapper"]

# Regex patterns for sqlmap output parsing
_INJECTION_HEADER_RE = re.compile(
    r"Parameter:\s+(?P<param>\S+)\s+\((?P<type>[^)]+)\)",
    re.IGNORECASE,
)
_INJECTION_TYPE_RE = re.compile(
    r"Type:\s+(?P<type>.+)",
    re.IGNORECASE,
)
_PAYLOAD_RE = re.compile(
    r"Payload:\s+(?P<payload>.+)",
    re.IGNORECASE,
)
_DBMS_RE = re.compile(
    r"back-end DBMS:\s+(?P<dbms>.+)",
    re.IGNORECASE,
)
_TARGET_URL_RE = re.compile(
    r"(?:URL|Target):\s+(?P<url>https?://\S+)",
    re.IGNORECASE,
)


@dataclass
class SqlmapFinding:
    """A single SQL injection finding extracted from sqlmap output.

    Attributes:
        parameter: The vulnerable parameter name.
        injection_type: Injection technique — ``'boolean-blind'``,
            ``'time-blind'``, ``'union'``, ``'error-based'``, or
            ``'stacked'``.
        payload: The proof-of-concept payload used.
        dbms: Detected back-end DBMS (e.g. ``'MySQL'``), if known.
        url: The target URL where the injection was found.
    """

    parameter: str
    injection_type: str
    payload: str
    dbms: str | None = None
    url: str = ""


class SqlmapWrapper:
    """Parse sqlmap console / log output into structured findings.

    sqlmap writes detailed results to stdout and its log directory.
    This wrapper extracts injection details using regex patterns that
    match sqlmap's well-known output format.

    Usage::

        wrapper = SqlmapWrapper()
        findings = await wrapper.parse_output(raw_text)
        vulns = wrapper.to_vulnerabilities(findings, host="target.com")
    """

    async def parse_output(self, text_content: str) -> list[SqlmapFinding]:
        """Parse raw sqlmap console output.

        Args:
            text_content: Complete sqlmap stdout/stderr text.

        Returns:
            List of :class:`SqlmapFinding` for each discovered injection.
        """
        findings: list[SqlmapFinding] = []
        current_param = ""
        current_type = ""
        current_url = ""
        dbms: str | None = None

        for line in text_content.splitlines():
            line = line.strip()
            if not line:
                continue

            # Detect target URL
            url_match = _TARGET_URL_RE.search(line)
            if url_match:
                current_url = url_match.group("url")
                continue

            # Detect DBMS
            dbms_match = _DBMS_RE.search(line)
            if dbms_match:
                dbms = dbms_match.group("dbms").strip()
                continue

            # Detect vulnerable parameter header
            param_match = _INJECTION_HEADER_RE.search(line)
            if param_match:
                current_param = param_match.group("param")
                continue

            # Detect injection type
            type_match = _INJECTION_TYPE_RE.match(line)
            if type_match:
                current_type = self._normalise_injection_type(
                    type_match.group("type").strip()
                )
                continue

            # Detect payload (this completes a finding)
            payload_match = _PAYLOAD_RE.match(line)
            if payload_match and current_param:
                payload = payload_match.group("payload").strip()
                findings.append(SqlmapFinding(
                    parameter=current_param,
                    injection_type=current_type,
                    payload=payload,
                    dbms=dbms,
                    url=current_url,
                ))
                # Reset type for next finding on same parameter
                current_type = ""

        logger.info(
            "Parsed %d SQL injection finding(s) from sqlmap", len(findings)
        )
        return findings

    async def parse_log(self, log_path: str) -> list[SqlmapFinding]:
        """Read a sqlmap log file from disk and parse it.

        Args:
            log_path: Filesystem path to sqlmap's log/target file.

        Returns:
            List of :class:`SqlmapFinding` results.

        Raises:
            FileNotFoundError: If *log_path* does not exist.
        """
        path = Path(log_path)
        if not path.exists():
            logger.error("sqlmap log file not found: %s", log_path)
            raise FileNotFoundError(
                f"sqlmap log file not found: {log_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_output(content)

    def to_vulnerabilities(
        self,
        findings: list[SqlmapFinding],
        host: str,
    ) -> list[Vulnerability]:
        """Convert sqlmap findings to Shannon :class:`Vulnerability` objects.

        Args:
            findings: Parsed sqlmap findings.
            host: The target host for attribution.

        Returns:
            List of :class:`Vulnerability` with ``severity='high'``.
        """
        vulns: list[Vulnerability] = []
        for finding in findings:
            vuln = Vulnerability(
                id=f"sqli-{uuid.uuid4().hex[:12]}",
                title=(
                    f"SQL Injection ({finding.injection_type}) "
                    f"in parameter '{finding.parameter}'"
                ),
                severity="high",
                description=(
                    f"SQL injection vulnerability found in parameter "
                    f"'{finding.parameter}' using {finding.injection_type} "
                    f"technique."
                ),
                host=host,
                url=finding.url,
                evidence=f"Payload: {finding.payload}",
                remediation=(
                    "Use parameterised queries / prepared statements. "
                    "Validate and sanitise all user inputs."
                ),
                tags=["sqli", finding.injection_type],
                metadata={
                    "dbms": finding.dbms,
                    "parameter": finding.parameter,
                    "injection_type": finding.injection_type,
                },
            )
            vulns.append(vuln)
        return vulns

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalise_injection_type(raw_type: str) -> str:
        """Normalise sqlmap's verbose type string to a short label."""
        raw_lower = raw_type.lower()
        if "boolean" in raw_lower or "blind" in raw_lower and "time" not in raw_lower:
            return "boolean-blind"
        if "time" in raw_lower:
            return "time-blind"
        if "union" in raw_lower:
            return "union"
        if "error" in raw_lower:
            return "error-based"
        if "stacked" in raw_lower:
            return "stacked"
        # Return the original, stripped, if no mapping matches
        return raw_type.lower().strip()
