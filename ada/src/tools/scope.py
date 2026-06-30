"""Engagement scope — authorization boundary for tool execution.

A core safety control (NVIDIA AI Red Team guidance: default-deny, only act on
explicitly authorized targets). Every tool run is checked against the
engagement :class:`Scope` before execution; out-of-scope targets are refused.

A scope is normally derived from the engagement target with
:meth:`Scope.from_target` (the target host + its subdomains, or the target IP),
and can be widened with extra domains/CIDRs from the CLI/config.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

__all__ = ["Scope", "is_onion_address", "is_v3_onion"]

# v3 onion service addresses are 56 base32 chars (Ed25519); v2 (the deprecated
# 16-char SHA1+RSA-1024 form) is hard-rejected per the OpSec threat model.
_V3_ONION_LABEL = re.compile(r"^[a-z2-7]{56}$")
_V2_ONION_LABEL = re.compile(r"^[a-z2-7]{16}$")


def _onion_service_label(host: str) -> str | None:
    """Return the onion service label (the part directly before ``.onion``).

    Handles bare (``<addr>.onion``) and subdomained (``x.<addr>.onion``) forms.
    Returns ``None`` if *host* is not a ``.onion`` address.
    """
    h = (host or "").strip().lower().rstrip(".")
    if not h.endswith(".onion"):
        return None
    labels = h.split(".")
    # labels[-1] == "onion"; the service address is the label before it.
    return labels[-2] if len(labels) >= 2 else ""


def is_onion_address(host: str) -> bool:
    """``True`` if *host* (or a URL/host:port) targets a ``.onion`` service."""
    return _onion_service_label(_extract_host(host)) is not None


def is_v3_onion(host: str) -> bool:
    """``True`` only for a valid 56-char v3 onion address (rejects v2/malformed)."""
    label = _onion_service_label(_extract_host(host))
    return bool(label and _V3_ONION_LABEL.match(label))


def _extract_host(target: str) -> str:
    """Pull the bare host out of a URL, host:port, or raw host/IP."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        t = urlparse(t).hostname or ""
    else:
        # Strip a :port suffix (but not part of an IPv6 literal).
        if t.count(":") == 1:
            t = t.split(":", 1)[0]
    return t.strip().strip("/").lower()


@dataclass
class Scope:
    """Allowed engagement targets.

    Attributes:
        domains: Allowed registrable hosts. A target matches if it equals one
            of these or is a subdomain of one.
        cidrs: Allowed IP networks (string form, e.g. ``"10.0.0.0/24"``).
        allow_all: Disable enforcement entirely (explicit opt-out; logged).
    """

    domains: set[str] = field(default_factory=set)
    cidrs: list[str] = field(default_factory=list)
    allow_all: bool = False

    @classmethod
    def from_target(
        cls,
        target: str,
        *,
        extra_domains: list[str] | None = None,
        extra_cidrs: list[str] | None = None,
        allow_all: bool = False,
    ) -> "Scope":
        """Build a default scope authorizing *target* (and its subdomains)."""
        domains: set[str] = set(d.lower().lstrip(".") for d in (extra_domains or []))
        cidrs: list[str] = list(extra_cidrs or [])

        host = _extract_host(target)
        if host:
            try:
                ip = ipaddress.ip_address(host)
                cidrs.append(f"{ip}/32" if ip.version == 4 else f"{ip}/128")
            except ValueError:
                domains.add(host)

        return cls(domains=domains, cidrs=cidrs, allow_all=allow_all)

    def is_in_scope(self, target: str) -> bool:
        """Return ``True`` if *target* is authorized under this scope."""
        host = _extract_host(target)

        # Onion safety control — runs even under allow_all: hard-reject the
        # deprecated v2 (16-char) / malformed onion forms (deanonymization
        # vector). Valid v3 addresses fall through to normal authorization.
        if _onion_service_label(host) is not None and not is_v3_onion(host):
            logger.warning("Rejecting non-v3 onion target: %s", host)
            return False

        if self.allow_all:
            return True

        if not host:
            return False

        # Onion v3 target → in scope if explicitly authorized in domains.
        if _onion_service_label(host) is not None:
            for d in self.domains:
                if host == d or host.endswith("." + d):
                    return True
            return False

        # IP target → must fall inside an allowed CIDR.
        try:
            ip = ipaddress.ip_address(host)
            for cidr in self.cidrs:
                try:
                    if ip in ipaddress.ip_network(cidr, strict=False):
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            pass

        # Domain target → equal to or a subdomain of an allowed domain.
        for d in self.domains:
            if host == d or host.endswith("." + d):
                return True
        return False

    def describe(self) -> str:
        if self.allow_all:
            return "scope: ALL (enforcement disabled)"
        parts = []
        if self.domains:
            parts.append("domains=" + ",".join(sorted(self.domains)))
        if self.cidrs:
            parts.append("cidrs=" + ",".join(self.cidrs))
        return "scope: " + ("; ".join(parts) if parts else "(empty — nothing in scope)")

    def to_dict(self) -> dict:
        """Serialise for persistence in an engagement file."""
        return {
            "domains": sorted(self.domains),
            "cidrs": list(self.cidrs),
            "allow_all": self.allow_all,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        """Rebuild a scope from its serialised form."""
        return cls(
            domains=set(data.get("domains", [])),
            cidrs=list(data.get("cidrs", [])),
            allow_all=bool(data.get("allow_all", False)),
        )
