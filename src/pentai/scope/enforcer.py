"""App-layer scope enforcement (§2, §5).

``ScopeEnforcer.check`` is the gate called before every tool dispatch. It does
the thing string matching cannot: it **resolves the hostname to IP addresses and
validates the machine**, re-running on every redirect hop so a redirect/DNS
escape cannot leave scope.

Authorization rule (exclusions always win):
    1. Excluded domain or excluded resolved-IP  -> VIOLATION
    2. Port not in allowed list                 -> VIOLATION
    3. Authorized by domain match OR every resolved IP in a declared CIDR -> ALLOW
    4. Otherwise                                 -> VIOLATION

A domain-only declaration (no CIDRs) is honored, but the host is still resolved
and the resulting IPs checked against exclusions — that closes DNS rebinding to
an excluded/internal address.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlsplit

from pentai.scope.model import ScopeDeclaration

# A resolver maps a hostname to a list of IP strings. Injectable for testing.
Resolver = Callable[[str], list[str]]

_DEFAULT_PORTS_BY_SCHEME = {"http": 80, "https": 443, "ftp": 21}


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None)
    return sorted({info[4][0] for info in infos})


@dataclass
class Decision:
    """Outcome of a scope check. ``resolved_ips`` feeds the egress filter."""

    allowed: bool
    target: str
    host: str
    port: Optional[int]
    resolved_ips: list[str] = field(default_factory=list)
    reason: str = ""

    def __bool__(self) -> bool:  # ergonomic: ``if enforcer.check(x):``
        return self.allowed


class ScopeViolation(Exception):
    """Raised when an out-of-scope target is dispatched. Message is the audit
    line: ``SCOPE VIOLATION``."""

    def __init__(self, decision: Decision):
        self.decision = decision
        super().__init__(f"SCOPE VIOLATION: {decision.target} — {decision.reason}")


@dataclass
class _ParsedTarget:
    host: str
    port: Optional[int]
    is_ip_literal: bool


def _parse_target(target: str) -> _ParsedTarget:
    """Accept a URL, ``host:port``, bare host, or IP literal."""
    raw = target.strip()
    if "://" in raw:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        port = parts.port or _DEFAULT_PORTS_BY_SCHEME.get(parts.scheme.lower())
    else:
        # host[:port] — careful with IPv6 literals in brackets
        if raw.startswith("[") and "]" in raw:
            host, _, rest = raw[1:].partition("]")
            port = int(rest.lstrip(":")) if rest.lstrip(":") else None
        elif raw.count(":") == 1:
            host, _, p = raw.partition(":")
            port = int(p) if p else None
        else:
            host, port = raw, None
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    return _ParsedTarget(host=host, port=port, is_ip_literal=is_ip)


class ScopeEnforcer:
    """Validates targets against one :class:`ScopeDeclaration`."""

    def __init__(self, scope: ScopeDeclaration, resolver: Resolver | None = None):
        self.scope = scope
        self._resolve = resolver or default_resolver

    def check(self, target: str) -> Decision:
        """Return a :class:`Decision` (never raises). Use :meth:`enforce` to raise."""
        parsed = _parse_target(target)
        host = parsed.host
        port = parsed.port

        if not host:
            return Decision(False, target, host, port, reason="unparseable target")

        if not self.scope.is_port_allowed(port):
            return Decision(
                False, target, host, port,
                reason=f"port {port} not in allowed ports {self.scope.ports}",
            )

        # Resolve to IP(s). IP literals resolve to themselves.
        if parsed.is_ip_literal:
            resolved = [host]
        else:
            if self.scope.is_domain_excluded(host):
                return Decision(False, target, host, port,
                                resolved_ips=[], reason="domain explicitly excluded")
            try:
                resolved = self._resolve(host)
            except (socket.gaierror, OSError) as exc:
                return Decision(False, target, host, port,
                                reason=f"DNS resolution failed: {exc}")
            if not resolved:
                return Decision(False, target, host, port,
                                reason="host did not resolve to any IP")

        ip_objs = [ipaddress.ip_address(ip) for ip in resolved]

        # Exclusions always win (closes DNS-rebind to excluded/internal IP).
        for ip in ip_objs:
            if self.scope.is_ip_excluded(ip):
                return Decision(False, target, host, port, resolved_ips=resolved,
                                reason=f"resolved IP {ip} is excluded")

        domain_ok = (not parsed.is_ip_literal) and self.scope.is_domain_authorized(host)
        all_ips_in_cidr = bool(self.scope.cidrs) and all(
            self.scope.is_ip_in_cidrs(ip) for ip in ip_objs
        )

        if domain_ok or all_ips_in_cidr:
            why = "domain authorized" if domain_ok else "resolved IP in CIDR scope"
            return Decision(True, target, host, port, resolved_ips=resolved, reason=why)

        return Decision(
            False, target, host, port, resolved_ips=resolved,
            reason="host neither in authorized domains nor resolved into a declared CIDR",
        )

    def enforce(self, target: str) -> Decision:
        """Like :meth:`check` but raises :class:`ScopeViolation` when denied."""
        decision = self.check(target)
        if not decision.allowed:
            raise ScopeViolation(decision)
        return decision

    def revalidate_redirect(self, from_url: str, to_url: str) -> Decision:
        """Re-check a redirect hop's destination. Rejects hops leaving scope."""
        decision = self.check(to_url)
        if not decision.allowed:
            decision.reason = f"redirect from {from_url} left scope: {decision.reason}"
        return decision
