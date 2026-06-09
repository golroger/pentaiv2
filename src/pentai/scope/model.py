"""Scope declaration model (§5).

The operator declares scope in one place with one entry per line and sane
defaults so setup is near-frictionless ("ergonomic"), while the model itself is
strict. A declaration is an immutable-ish value object: it is the single input
to both the app-layer check and the sandbox egress filter, so it must be
serializable and comparable.

Declaration file grammar (one directive per line; ``#`` comments allowed)::

    domain   example.com            # host (and, by default, its subdomains)
    cidr     10.0.0.0/24            # IP range
    ip       192.168.1.10           # single host (stored as /32 or /128)
    port     80,443,8080-8090       # allowed destination ports
    exclude  admin.example.com      # carve-out (domain or IP/CIDR)

Bare lines without a directive are treated as ``domain`` if they look like a
hostname, otherwise as ``cidr``/``ip``. Ports default to 80,443 when none given.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

_DEFAULT_PORTS = (80, 443)


def _is_hostname(token: str) -> bool:
    return bool(_HOSTNAME_RE.match(token)) and not token.replace(".", "").isdigit()


def _parse_ports(spec: str) -> list[int]:
    """Parse ``80,443,8080-8090`` into a sorted unique port list."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            for p in range(int(lo), int(hi) + 1):
                ports.add(p)
        else:
            ports.add(int(chunk))
    bad = [p for p in ports if not (0 < p <= 65535)]
    if bad:
        raise ValueError(f"invalid port(s): {bad}")
    return sorted(ports)


class ScopeDeclaration(BaseModel):
    """Authorized testing scope. Hosts are matched by name (with subdomains by
    default); the resolved IP is what the enforcer actually validates."""

    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=lambda: list(_DEFAULT_PORTS))
    # Exclusions take precedence over everything else.
    exclude_domains: list[str] = Field(default_factory=list)
    exclude_cidrs: list[str] = Field(default_factory=list)
    # If true, a declared domain also authorizes its subdomains.
    include_subdomains: bool = True

    # ---- normalized accessors ----
    def networks(self) -> list[ipaddress._BaseNetwork]:
        return [ipaddress.ip_network(c, strict=False) for c in self.cidrs]

    def excluded_networks(self) -> list[ipaddress._BaseNetwork]:
        return [ipaddress.ip_network(c, strict=False) for c in self.exclude_cidrs]

    def domain_matches(self, host: str, patterns: Iterable[str]) -> bool:
        host = host.lower().rstrip(".")
        for pat in patterns:
            pat = pat.lower().rstrip(".")
            if host == pat:
                return True
            if self.include_subdomains and host.endswith("." + pat):
                return True
        return False

    def is_domain_authorized(self, host: str) -> bool:
        return self.domain_matches(host, self.domains)

    def is_domain_excluded(self, host: str) -> bool:
        return self.domain_matches(host, self.exclude_domains)

    def is_ip_excluded(self, ip: ipaddress._BaseAddress) -> bool:
        return any(ip in net for net in self.excluded_networks())

    def is_ip_in_cidrs(self, ip: ipaddress._BaseAddress) -> bool:
        return any(ip in net for net in self.networks())

    def is_port_allowed(self, port: int | None) -> bool:
        # ``None`` means "port not yet known" (e.g. pre-connect); allow and let
        # the connect-time / egress check enforce it.
        return port is None or port in self.ports

    # ---- parsing ----
    @classmethod
    def parse_lines(cls, lines: Iterable[str]) -> "ScopeDeclaration":
        decl = cls(ports=[])
        explicit_ports: list[int] = []
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in {
                "domain", "cidr", "ip", "port", "ports", "exclude",
            }:
                directive, value = parts[0].lower(), parts[1].strip()
            else:
                directive, value = "", line
            decl._apply(directive, value, explicit_ports)
        decl.ports = sorted(set(explicit_ports)) or list(_DEFAULT_PORTS)
        return decl

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopeDeclaration":
        text = Path(path).read_text(encoding="utf-8")
        return cls.parse_lines(text.splitlines())

    def _apply(self, directive: str, value: str, explicit_ports: list[int]) -> None:
        if directive in {"port", "ports"}:
            explicit_ports.extend(_parse_ports(value))
            return
        if directive == "exclude":
            self._add_target(value, exclude=True)
            return
        if directive == "domain":
            self.domains.append(value)
            return
        if directive in {"cidr", "ip"}:
            self.cidrs.append(self._normalize_ip(value))
            return
        # bare line — infer
        self._add_target(value, exclude=False)

    def _add_target(self, value: str, *, exclude: bool) -> None:
        if _is_hostname(value):
            (self.exclude_domains if exclude else self.domains).append(value)
        else:
            (self.exclude_cidrs if exclude else self.cidrs).append(
                self._normalize_ip(value)
            )

    @staticmethod
    def _normalize_ip(value: str) -> str:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        addr = ipaddress.ip_address(value)
        suffix = 32 if addr.version == 4 else 128
        return f"{addr}/{suffix}"
