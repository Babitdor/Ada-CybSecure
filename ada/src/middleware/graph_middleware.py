"""Graph middleware — auto-loads and persists the attack graph for each agent.

Mirrors apps/worker/src/middleware/graph-middleware.ts

Lifecycle:
  1. transform_request(): Load the attack graph from workspace, generate
     a text summary, and inject it into the agent's context.
  2. Agent runs, discovers hosts/vulns/credentials, writes findings.
  3. transform_response(): Parse the agent's structured output for new
     graph entries, update the graph, and save to disk.

This middleware ensures every agent in the pipeline has access to the
cumulative knowledge discovered by previous agents.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from ada.src.services.knowledge_graph import GRAPH_FILENAME, AttackGraph
from ada.src.types.graph import (
    Credential,
    HostNode,
    ServiceNode,
    Vulnerability,
)

logger = logging.getLogger(__name__)


__all__ = ["GraphMiddleware"]


class GraphMiddleware:
    """Middleware that manages the attack graph lifecycle for each agent.

    On request: loads the current graph and injects a summary into context.
    On response: parses agent output for structured findings and persists
    the updated graph.

    Args:
        deliverables_path: Path to the workspace deliverables directory.
        agent_name: Name of the agent this middleware is attached to.
        inject_summary: Whether to inject the graph summary into context.
    """

    def __init__(
        self,
        deliverables_path: str,
        agent_name: str,
        inject_summary: bool = True,
    ):
        self._deliverables_path = deliverables_path
        self._agent_name = agent_name
        self._inject_summary = inject_summary
        self._graph: AttackGraph | None = None

    @property
    def graph(self) -> AttackGraph | None:
        """Access the currently loaded graph (available after transform_request)."""
        return self._graph

    def transform_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Load the attack graph and inject its summary into the agent context.

        The summary is prepended to the system prompt so the agent knows
        what has been discovered so far in the engagement.
        """
        graph_path = Path(self._deliverables_path) / GRAPH_FILENAME
        self._graph = AttackGraph.load(graph_path)

        if not self._inject_summary:
            return request

        # Only inject if the graph has meaningful data
        if self._graph.stats["hosts"] == 0 and self._graph.stats["vulnerabilities"] == 0:
            logger.debug("Graph is empty — skipping summary injection for %s", self._agent_name)
            return request

        summary = self._graph.summary()

        # Inject into messages as a system context block
        messages = request.get("messages", [])
        context_message = {
            "role": "user",
            "content": (
                f"<attack_graph_context>\n"
                f"The following is the current state of the attack surface discovered "
                f"by previous agents in this engagement. Use this information to guide "
                f"your analysis and avoid re-discovering known assets.\n\n"
                f"{summary}\n"
                f"</attack_graph_context>"
            ),
        }

        # Prepend the context message before the actual task message
        if messages:
            messages = [context_message] + messages
        else:
            messages = [context_message]

        request["messages"] = messages
        logger.info(
            "Injected graph context for %s (%s)",
            self._agent_name,
            self._graph._compact_stats(),
        )
        return request

    def transform_response(self, response: dict[str, Any]) -> dict[str, Any]:
        """Parse agent output for structured findings and update the graph.

        Looks for structured JSON blocks in the agent's output that contain
        host, vulnerability, or credential data. Updates the graph and
        saves it to disk.
        """
        if self._graph is None:
            logger.warning("Graph not loaded — skipping response transform for %s", self._agent_name)
            return response

        # Try to extract structured findings from the agent's messages
        messages = response.get("messages", [])
        new_findings = 0

        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content", "")
            if isinstance(content, str):
                new_findings += self._extract_and_add_findings(content)

        if new_findings > 0:
            try:
                self._graph.save_to_workspace(self._deliverables_path)
                logger.info(
                    "Agent %s added %d new findings to graph (%s)",
                    self._agent_name,
                    new_findings,
                    self._graph._compact_stats(),
                )
            except Exception as e:
                logger.error("Failed to save graph after %s: %s", self._agent_name, e)
        else:
            # Save anyway to capture any changes from the load
            try:
                self._graph.save_to_workspace(self._deliverables_path)
            except Exception as e:
                logger.debug("No new findings from %s, save skipped: %s", self._agent_name, e)

        return response

    def _extract_and_add_findings(self, content: str) -> int:
        """Extract structured JSON findings from agent output text.

        Looks for JSON blocks wrapped in ```json ... ``` fences or
        standalone JSON objects that match known finding schemas.

        Returns the number of new findings added.
        """
        count = 0

        # Extract JSON blocks from markdown code fences
        json_blocks = self._extract_json_blocks(content)

        for block in json_blocks:
            try:
                data = json.loads(block)
            except json.JSONDecodeError:
                continue

            if isinstance(data, dict):
                count += self._process_finding_dict(data)
            elif isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        count += self._process_finding_dict(item)

        return count

    def _process_finding_dict(self, data: dict[str, Any]) -> int:
        """Process a single finding dictionary and add to graph.

        Detects the type of finding based on its keys and adds it
        to the appropriate graph collection.
        """
        count = 0

        # Detect host findings
        if "address" in data and ("services" in data or "port" in data or "hostname" in data):
            try:
                services = []
                for svc_data in data.get("services", []):
                    if isinstance(svc_data, dict) and "port" in svc_data:
                        services.append(ServiceNode(**{
                            k: v for k, v in svc_data.items()
                            if k in ServiceNode.__dataclass_fields__
                        }))

                host = HostNode(
                    address=data["address"],
                    hostname=data.get("hostname", ""),
                    os=data.get("os", ""),
                    services=services,
                    tags=data.get("tags", []),
                )
                self._graph.add_host(host)
                count += 1
            except Exception as e:
                logger.debug("Failed to parse host finding: %s", e)

        # Detect vulnerability findings
        if "severity" in data and ("title" in data or "cve" in data or "vulnerability" in data):
            try:
                vuln = Vulnerability(
                    cve=data.get("cve"),
                    title=data.get("title", data.get("vulnerability", "")),
                    description=data.get("description", ""),
                    severity=data.get("severity", "medium"),
                    cvss_score=data.get("cvss_score") or data.get("cvss"),
                    host=data.get("host", ""),
                    port=data.get("port"),
                    url=data.get("url", ""),
                    evidence=data.get("evidence", ""),
                    confidence=data.get("confidence", 0.5),
                    exploitable=data.get("exploitable", False),
                    mitre_techniques=data.get("mitre_techniques", []),
                    remediation=data.get("remediation"),
                    discovered_by=self._agent_name,
                )
                self._graph.add_vulnerability(vuln)
                count += 1
            except Exception as e:
                logger.debug("Failed to parse vulnerability finding: %s", e)

        # Detect credential findings
        if "username" in data and ("password" in data or "credential_type" in data or "value" in data):
            try:
                cred = Credential(
                    username=data["username"],
                    credential_type=data.get("credential_type", "password"),
                    value=data.get("value", data.get("password", "")),
                    source=data.get("source", self._agent_name),
                    host=data.get("host", ""),
                    valid=data.get("valid"),
                    discovered_by=self._agent_name,
                )
                self._graph.add_credential(cred)
                count += 1
            except Exception as e:
                logger.debug("Failed to parse credential finding: %s", e)

        return count

    @staticmethod
    def _extract_json_blocks(text: str) -> list[str]:
        """Extract JSON content from markdown code fences and bare JSON objects.

        Handles:
        - ```json ... ``` fences
        - ``` ... ``` fences (untyped)
        - Bare { ... } objects at the start of a line
        """
        blocks: list[str] = []

        # Extract from code fences
        import re
        fence_pattern = re.compile(r"```(?:json)?\s*\n(.*?)\n```", re.DOTALL)
        for match in fence_pattern.finditer(text):
            block = match.group(1).strip()
            if block.startswith(("{", "[")):
                blocks.append(block)

        # If no fenced blocks, try to find bare JSON objects
        if not blocks:
            brace_pattern = re.compile(r"^\s*(\{.*?\})\s*$", re.MULTILINE | re.DOTALL)
            for match in brace_pattern.finditer(text):
                blocks.append(match.group(1))

        return blocks
