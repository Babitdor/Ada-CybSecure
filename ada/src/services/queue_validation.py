"""Queue validation service for exploitation decisions.

Mirrors apps/worker/src/services/queue-validation.ts
"""

from pathlib import Path
from typing import Literal

from ada.src.types.agents import VulnType
from ada.src.types.errors import PentestError
from ada.src.types.result import Err, Result, err, ok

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


async def validate_queue_safe(vuln_type: VulnType, repo_path: str) -> Result[dict, PentestError]:
    """Validate queue file exists and return exploitation decision."""
    import json as _json

    filename = QUEUE_FILENAMES.get(vuln_type)
    if not filename:
        return err(
            PentestError(
                f"Unknown vuln type: {vuln_type}",
                "config",
                False,
                {"vuln_type": vuln_type},
            )
        )

    queue_path = Path(repo_path) / ".shannon/deliverables" / filename

    if not queue_path.exists():
        # Deliverable may be pending — check if agent is still running
        # Return retryable error so Temporal can retry
        return err(
            PentestError(
                f"Queue file not found (may be in progress): {filename}",
                "filesystem",
                True,  # retryable
                {"vuln_type": vuln_type, "filename": filename},
            )
        )

    try:
        content = queue_path.read_text(encoding="utf-8")
        data = _json.loads(content)
    except (_json.JSONDecodeError, UnicodeDecodeError) as e:
        return err(
            PentestError(
                f"Invalid queue file: {filename}: {e}",
                "validation",
                False,
                {"vuln_type": vuln_type, "filename": filename},
            )
        )

    return ok(data)


async def validate_queue_and_deliverable(vuln_type: VulnType, repo_path: str) -> None:
    """Validate queue file exists and is valid JSON. Raises on failure."""
    result = await validate_queue_safe(vuln_type, repo_path)
    if isinstance(result, Err.__class__):
        raise result.error


async def check_exploitation_decision(vuln_type: VulnType, repo_path: str) -> dict:
    """Read queue and return exploitation decision.

    Returns dict with:
        should_exploit: bool
        should_retry: bool
        vulnerability_count: int
        vuln_type: str
    """
    result = await validate_queue_safe(vuln_type, repo_path)
    if isinstance(result, (dict, str, list)):
        data = result
    elif hasattr(result, 'ok') and result.ok:
        data = result.value
    else:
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
