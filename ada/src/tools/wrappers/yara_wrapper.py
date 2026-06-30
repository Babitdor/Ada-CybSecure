"""YARA scan output parser.

Mirrors apps/worker/src/tools/wrappers/yaraWrapper.ts

Parses YARA's default text output (with ``-s`` for string matches)
into structured :class:`YaraMatch` objects for threat analysis.
"""

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

__all__ = ["YaraMatch", "YaraWrapper"]

# YARA default output line: <rule> [<tag1>,<tag2>] <file_path>
_RULE_LINE_RE = re.compile(
    r"^(?P<rule>\S+)"
    r"(?:\s+\[(?P<tags>[^\]]*)\])?"
    r"\s+(?P<file>.+)$"
)

# YARA -s string match line: 0x<offset>:<identifier>: <data>
_STRING_LINE_RE = re.compile(
    r"^0x(?P<offset>[0-9a-fA-F]+):(?P<identifier>\S+):\s+(?P<data>.*)$"
)


@dataclass
class YaraMatch:
    """A single YARA rule match against a file.

    Attributes:
        rule: Name of the matched YARA rule.
        file_path: Path to the file that matched.
        tags: YARA rule tags (declared with ``rule name : tag1 tag2``).
        meta: Rule metadata key-value pairs (if available).
        strings: Matched string details — each dict contains
            ``offset`` (hex string), ``identifier`` (e.g.
            ``$s1``), and ``data`` (matched bytes as text).
    """

    rule: str
    file_path: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)
    strings: list[dict] = field(default_factory=list)


class YaraWrapper:
    """Parse YARA scan output into structured match objects.

    Expects output from::

        yara -r -s <rules.yar> <target_dir>

    where ``-s`` causes YARA to print matching strings.

    Usage::

        wrapper = YaraWrapper()
        matches = await wrapper.parse_file("yara_output.txt")
        for m in matches:
            print(f"Rule {m.rule} matched {m.file_path}")
    """

    async def parse_output(self, text_content: str) -> list[YaraMatch]:
        """Parse raw YARA text output.

        Args:
            text_content: Complete YARA stdout text (with ``-s``).

        Returns:
            List of :class:`YaraMatch` for each rule/file combination.
        """
        matches: list[YaraMatch] = []
        current_match: YaraMatch | None = None

        for line in text_content.splitlines():
            line = line.rstrip()
            if not line:
                continue

            # Try to match a string-match detail line first (indented
            # or starting with "0x")
            string_m = _STRING_LINE_RE.match(line.lstrip())
            if string_m and current_match is not None:
                current_match.strings.append({
                    "offset": string_m.group("offset"),
                    "identifier": string_m.group("identifier"),
                    "data": string_m.group("data"),
                })
                continue

            # Try to match a rule header line
            rule_m = _RULE_LINE_RE.match(line)
            if rule_m:
                rule_name = rule_m.group("rule")
                file_path = rule_m.group("file").strip()
                tags_raw = rule_m.group("tags") or ""
                tags = [
                    t.strip()
                    for t in tags_raw.split(",")
                    if t.strip()
                ]

                current_match = YaraMatch(
                    rule=rule_name,
                    file_path=file_path,
                    tags=tags,
                )
                matches.append(current_match)
                continue

            # Unrecognised line — log at debug level
            logger.debug("Unrecognised YARA output line: %s", line)

        logger.info(
            "Parsed %d YARA match(es) from output", len(matches)
        )
        return matches

    async def parse_file(self, output_path: str) -> list[YaraMatch]:
        """Read a YARA output file from disk and parse it.

        Args:
            output_path: Filesystem path to the saved YARA output.

        Returns:
            List of :class:`YaraMatch` results.

        Raises:
            FileNotFoundError: If *output_path* does not exist.
        """
        path = Path(output_path)
        if not path.exists():
            logger.error("YARA output file not found: %s", output_path)
            raise FileNotFoundError(
                f"YARA output file not found: {output_path}"
            )

        content = path.read_text(encoding="utf-8")
        return await self.parse_output(content)
