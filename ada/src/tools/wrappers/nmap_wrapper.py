"""Nmap XML output parser.

Mirrors apps/worker/src/tools/wrappers/nmapWrapper.ts

Parses Nmap's ``-oX`` XML output into structured :class:`HostNode` and
:class:`ServiceNode` objects that populate Shannon's attack surface graph.
"""

import logging
import xml.etree.ElementTree as ET
from pathlib import Path

from ada.src.types.graph import HostNode, ServiceNode

logger = logging.getLogger(__name__)

__all__ = ["NmapWrapper"]


class NmapWrapper:
    """Parse Nmap XML output into graph nodes.

    Handles the standard ``-oX`` format produced by::

        nmap -sV -sC -p- -oX output.xml <target>

    Usage::

        wrapper = NmapWrapper()
        hosts = await wrapper.parse_file("scan.xml")
        for host in hosts:
            print(host.address, [s.port for s in host.services])
    """

    async def parse_xml(self, xml_content: str) -> list[HostNode]:
        """Parse raw XML string into a list of :class:`HostNode`.

        Args:
            xml_content: Complete Nmap XML output as a string.

        Returns:
            List of discovered hosts with their services.
        """
        hosts: list[HostNode] = []
        try:
            root = ET.fromstring(xml_content)
            for host_elem in root.findall("host"):
                host = self._parse_host(host_elem)
                if host is not None:
                    hosts.append(host)
            logger.info("Parsed %d host(s) from Nmap XML", len(hosts))
        except ET.ParseError as exc:
            logger.error("Failed to parse Nmap XML: %s", exc)
        except Exception as exc:
            logger.error("Unexpected error parsing Nmap output: %s", exc)
        return hosts

    async def parse_file(self, xml_path: str) -> list[HostNode]:
        """Read an Nmap XML file from disk and parse it.

        Args:
            xml_path: Filesystem path to the ``-oX`` output file.

        Returns:
            List of discovered hosts with their services.

        Raises:
            FileNotFoundError: If *xml_path* does not exist.
        """
        path = Path(xml_path)
        if not path.exists():
            logger.error("Nmap XML file not found: %s", xml_path)
            raise FileNotFoundError(f"Nmap XML file not found: {xml_path}")

        content = path.read_text(encoding="utf-8")
        return await self.parse_xml(content)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_host(self, host_elem: ET.Element) -> HostNode | None:
        """Extract a single ``<host>`` element into a :class:`HostNode`."""
        # Determine host status
        status_elem = host_elem.find("status")
        status = (
            status_elem.get("state", "unknown")
            if status_elem is not None
            else "unknown"
        )

        # Extract address (prefer IPv4, fall back to first address)
        address = ""
        hostname = ""
        for addr_elem in host_elem.findall("address"):
            addr_type = addr_elem.get("addrtype", "")
            if addr_type == "ipv4":
                address = addr_elem.get("addr", "")
                break
            elif addr_type == "ipv6" and not address:
                address = addr_elem.get("addr", "")

        if not address:
            logger.debug("Skipping host element with no address")
            return None

        # Extract hostname(s)
        hostnames_elem = host_elem.find("hostnames")
        if hostnames_elem is not None:
            hn_elem = hostnames_elem.find("hostname")
            if hn_elem is not None:
                hostname = hn_elem.get("name", "")

        # Extract OS detection
        os_name = ""
        os_elem = host_elem.find("os")
        if os_elem is not None:
            osmatch = os_elem.find("osmatch")
            if osmatch is not None:
                os_name = osmatch.get("name", "")

        # Parse open ports / services
        services: list[ServiceNode] = []
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                service = self._parse_port(port_elem)
                if service is not None:
                    services.append(service)

        return HostNode(
            address=address,
            hostname=hostname,
            os=os_name,
            status=status,
            services=services,
        )

    def _parse_port(self, port_elem: ET.Element) -> ServiceNode | None:
        """Extract a single ``<port>`` element into a :class:`ServiceNode`."""
        try:
            port_id = int(port_elem.get("portid", "0"))
            protocol = port_elem.get("protocol", "tcp")
        except (ValueError, TypeError):
            logger.debug("Skipping port element with invalid portid")
            return None

        # Port state
        state_elem = port_elem.find("state")
        state = (
            state_elem.get("state", "unknown")
            if state_elem is not None
            else "unknown"
        )

        # Service detection
        service_elem = port_elem.find("service")
        service_name = ""
        product = ""
        version = ""
        extra_info = ""
        if service_elem is not None:
            service_name = service_elem.get("name", "")
            product = service_elem.get("product", "")
            version = service_elem.get("version", "")
            extra_info = service_elem.get("extrainfo", "")

        # NSE script output
        scripts: dict[str, str] = {}
        for script_elem in port_elem.findall("script"):
            script_id = script_elem.get("id", "")
            script_output = script_elem.get("output", "")
            if script_id:
                scripts[script_id] = script_output

        return ServiceNode(
            port=port_id,
            protocol=protocol,
            service=service_name,
            product=product,
            version=version,
            extra_info=extra_info,
            state=state,
            scripts=scripts,
        )
