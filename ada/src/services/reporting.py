"""Report assembly service.

Mirrors apps/worker/src/services/reporting.ts, and adds the CyberHarness
reporting pipeline (§11): render the engagement :class:`AttackGraph` (+ Finding
Packets) through Jinja2 templates to Markdown / CSV, optionally to PDF, and push
to DefectDojo.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from ada.src.types.errors import ErrorCode, PentestError

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Report type → template file.
_TEMPLATES = {
    "technical": "technical.md.j2",
    "executive": "executive.md.j2",
    "scorecard": "scorecard.csv.j2",
}


async def assemble_final_report(
    source_dir: str,
    deliverables_subdir: str | None = None,
    logger = None,
) -> str:
    """Assemble final report from specialist deliverables."""
    subdir = deliverables_subdir or ".shannon/deliverables"
    deliverable_dir = Path(source_dir) / subdir

    deliverable_files = [
        ("Injection", "injection_exploitation_evidence.md", False),
        ("XSS", "xss_exploitation_evidence.md", False),
        ("Authentication", "auth_exploitation_evidence.md", False),
        ("SSRF", "ssrf_exploitation_evidence.md", False),
        ("Authorization", "authz_exploitation_evidence.md", False),
    ]

    sections = []

    for name, filename, required in deliverable_files:
        filepath = deliverable_dir / filename
        if filepath.exists():
            content = filepath.read_text(encoding="utf-8")
            sections.append(content)
            if logger:
                logger.info(f"Added {name} findings")
        elif required:
            raise PentestError(
                f"Required deliverable file not found: {filename}",
                "filesystem",
                False,
                {"deliverable_file": filename, "source_dir": source_dir},
                ErrorCode.DELIVERABLE_NOT_FOUND,
            )
        else:
            if logger:
                logger.warn(f"Skipping {name}: no deliverable found")

    return "\n\n".join(sections)


def inject_model_into_report(report: str, model: str) -> str:
    """Inject model name into the final report metadata."""
    import re
    report = re.sub(
        r"{{AI_MODEL}}",
        model,
        report,
    )
    return report


# ── CyberHarness reporting pipeline (§11) ──────────────────────────────


def _sorted_vulns(graph: Any) -> list[Any]:
    return sorted(
        getattr(graph, "vulnerabilities", {}).values(),
        key=lambda v: _SEV_ORDER.get(getattr(v, "severity", "info"), 5),
    )


def _render_context(graph: Any, *, engagement: str, packets: list | None, model: str | None) -> dict:
    stats = graph.stats
    vulns = _sorted_vulns(graph)
    return {
        "engagement": engagement,
        "graph": graph,
        "stats": stats,
        "severity_breakdown": stats.get("severity_breakdown", {}),
        "hosts": list(graph.hosts.values()),
        "vulnerabilities": vulns,
        "top_risks": [v for v in vulns if getattr(v, "severity", "") in ("critical", "high")][:10],
        "chains": getattr(graph, "chains", []),
        "credentials": list(getattr(graph, "credentials", {}).values()),
        "packets": packets or [],
        "transport": "TOR" if any(getattr(p, "transport", "") == "TOR" for p in (packets or [])) else "CLEARNET",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": model,
    }


def render_report(
    graph: Any,
    *,
    engagement: str,
    report_type: str = "technical",
    packets: list | None = None,
    model: str | None = None,
) -> str:
    """Render an :class:`AttackGraph` to report text via a Jinja2 template."""
    if report_type not in _TEMPLATES:
        raise ValueError(f"Unknown report type {report_type!r}. Options: {', '.join(_TEMPLATES)}")

    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=()),  # plaintext output
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template(_TEMPLATES[report_type])
    return template.render(**_render_context(graph, engagement=engagement, packets=packets, model=model))


def render_pdf(markdown_text: str, out_path: str | Path) -> Path:
    """Render report text to PDF (requires the ``pdf`` extra: weasyprint)."""
    try:
        from weasyprint import HTML
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise PentestError(
            "PDF rendering needs the 'pdf' extra: pip install 'ada-operator[pdf]'",
            "filesystem", False, {}, ErrorCode.DELIVERABLE_NOT_FOUND,
        ) from exc

    # Minimal HTML wrapper; <pre> keeps the Markdown readable without a full
    # MD→HTML pass (kept dependency-light).
    html = f"<html><body><pre style='font-family:monospace;white-space:pre-wrap'>{markdown_text}</pre></body></html>"
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html).write_pdf(str(out))
    return out


def generate_report(
    engagement: Any,
    *,
    report_type: str = "technical",
    fmt: str = "md",
    model: str | None = None,
) -> Path:
    """Render and persist a report for an :class:`~ada.src.engagement.Engagement`.

    Writes into ``<engagement>/reports/`` and returns the file path. ``fmt`` is
    one of ``md`` / ``csv`` / ``pdf`` (pdf needs the optional extra).
    """
    from ada.src.types.finding_packet import read_packets

    graph = engagement.load_graph()
    packets = read_packets(engagement.graph_dir)
    text = render_report(
        graph, engagement=engagement.name, report_type=report_type, packets=packets, model=model
    )

    ext = "csv" if report_type == "scorecard" else fmt
    reports_dir = engagement.reports_dir
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    out = reports_dir / f"{report_type}_{stamp}.{ext}"

    if ext == "pdf":
        return render_pdf(text, out)
    out.write_text(text, encoding="utf-8")
    logger.info("Wrote %s report to %s", report_type, out)
    return out


def push_defectdojo(
    report_path: str | Path,
    *,
    url: str,
    api_key: str,
    engagement_id: int,
    scan_type: str = "Generic Findings Import",
) -> dict:
    """Upload a findings export to a DefectDojo instance (best-effort)."""
    import httpx

    with open(report_path, "rb") as fh:
        resp = httpx.post(
            f"{url.rstrip('/')}/api/v2/import-scan/",
            headers={"Authorization": f"Token {api_key}"},
            data={"engagement": engagement_id, "scan_type": scan_type},
            files={"file": fh},
            timeout=60,
        )
    resp.raise_for_status()
    return resp.json()
