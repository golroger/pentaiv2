"""Egress policy derivation (§6).

Turns the single :class:`~pentai.scope.model.ScopeDeclaration` into the concrete
allow-list the gateway enforces. Because egress filtering is IP-based, declared
*domains* are resolved to addresses here using the SAME resolver the app-layer
enforcer uses — so the app check and the packet-level filter share one source of
truth and cannot diverge. Excluded networks are removed from the allow-list.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from pentai.scope.enforcer import Resolver, default_resolver
from pentai.scope.model import ScopeDeclaration


@dataclass
class EgressPolicy:
    """Concrete allow-list passed to the gateway as environment variables."""

    cidrs: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    dns_resolver: str = "127.0.0.11"

    @classmethod
    def from_scope(
        cls,
        scope: ScopeDeclaration,
        *,
        dns_resolver: str = "127.0.0.11",
        resolver: Resolver | None = None,
    ) -> "EgressPolicy":
        resolve = resolver or default_resolver
        nets: set[str] = set(scope.cidrs)

        # Resolve declared domains to host routes.
        for domain in scope.domains:
            try:
                for ip in resolve(domain):
                    addr = ipaddress.ip_address(ip)
                    suffix = 32 if addr.version == 4 else 128
                    nets.add(f"{addr}/{suffix}")
            except OSError:
                # Unresolvable now → simply not added; nothing is opened for it.
                continue

        # Subtract anything that overlaps an excluded network.
        excluded = scope.excluded_networks()
        allowed = [
            c for c in sorted(nets)
            if not any(
                ipaddress.ip_network(c, strict=False).overlaps(ex) for ex in excluded
            )
        ]
        return cls(cidrs=allowed, ports=list(scope.ports), dns_resolver=dns_resolver)

    def gateway_env(self) -> dict[str, str]:
        return {
            "ALLOW_CIDRS": " ".join(self.cidrs),
            "ALLOW_PORTS": " ".join(str(p) for p in self.ports),
            "DNS_RESOLVER": self.dns_resolver,
        }
