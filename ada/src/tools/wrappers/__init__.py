"""Tool output-parsing wrappers.

Mirrors apps/worker/src/tools/wrappers/

Each wrapper knows how to parse a specific tool's raw output into
Shannon's graph types (HostNode, ServiceNode, Vulnerability, etc.),
providing a uniform interface for agent consumption.
"""

from .nmap_wrapper import NmapWrapper
from .nuclei_wrapper import NucleiWrapper
from .subfinder_wrapper import SubfinderWrapper
from .whatweb_wrapper import WhatWebWrapper, TechnologyFingerprint
from .ffuf_wrapper import FfufWrapper, FfufResult
from .sqlmap_wrapper import SqlmapWrapper, SqlmapFinding
from .yara_wrapper import YaraWrapper, YaraMatch

__all__ = [
    "NmapWrapper",
    "NucleiWrapper",
    "SubfinderWrapper",
    "WhatWebWrapper",
    "TechnologyFingerprint",
    "FfufWrapper",
    "FfufResult",
    "SqlmapWrapper",
    "SqlmapFinding",
    "YaraWrapper",
    "YaraMatch",
]
