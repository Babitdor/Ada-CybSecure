"""Queue validation service for exploitation decisions.

Mirrors apps/worker/src/services/queue-validation.ts
"""

import json as _json
from pathlib import Path
from typing import Literal

from ada.src.types.agents import VulnType
from ada.src.types import PentestError

VulnTypeSlug = Literal[
    "injection", "xss", "auth", "ssrf", "authz",
    "injection-vuln", "xss-vuln", "auth-vuln", "ssrf-vuln", "authz-vuln",
]

QUEUE_FILENAMES: dict[VulnTypeSlug, str] = {
    "injection": "injection_vuln_queue.json",
    "xss": "xss_vuln_queue.json",
    "auth": "auth_vuln_queue.json",
    "ssrf": "ssrf_vuln_queue.json",
    "authz": "authz_vuln_queue.json",
}


async def validate_queue_safe(vuln_type: VulnType, repo_path: str) -> dict | None:
    """Validate queue file exists and return exploitation decision, or None on failure."""
    filename = QUEUE_FILENAMES.get(vuln_type)
    if not filename:
        return None

    queue_path = Path(repo_path) / ".shannon/deliverables" / filename
    if not queue_path.exists():
        return None

    try:
        content = queue_path.read_text(encoding="utf-8")
        return _json.loads(content)
    except (_json.JSONDecodeError, UnicodeDecodeError):
        return None


async def validate_queue_and_deliverable(vuln_type: VulnType, repo_path: str) -> None:
    """Validate queue file exists and is valid JSON. Raises on failure."""
    data = await validate_queue_safe(vuln_type, repo_path)
    if data is None:
        raise PentestError(
            f"Queue file not found or invalid for {vuln_type}",
            "filesystem",
            True,
            {"vuln_type": vuln_type},
        )


async def check_exploitation_decision(vuln_type: VulnType, repo_path: str) -> dict:
    """Read queue and return exploitation decision."""
    data = await validate_queue_safe(vuln_type, repo_path)
    if data is not None:
        vulns = data.get("vulnerabilities", [])
        return {
            "should_exploit": len(vulns) > 0,
            "should_retry": False,
            "vulnerability_count": len(vulns),
            "vuln_type": vuln_type,
        }
    return {
        "should_exploit": False,
        "should_retry": False,
        "vulnerability_count": 0,
        "vuln_type": vuln_type,
    }

    vulnerabilities = data.get("vulnerabilities", []) if isinstance(data, dict) else []

    return {
        "should_exploit": len(vulnerabilities) > 0,
        "should_retry": False,
        "vulnerability_count": len(vulnerabilities),
        "vuln_type": vuln_type,
    }
