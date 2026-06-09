import pytest

from pentai.scope.enforcer import ScopeEnforcer, ScopeViolation
from pentai.scope.model import ScopeDeclaration


def fixed_resolver(mapping):
    def _resolve(host):
        if host not in mapping:
            raise OSError(f"no mapping for {host}")
        return mapping[host]
    return _resolve


def test_domain_authorized_resolves_in_scope():
    scope = ScopeDeclaration(domains=["target.local"], cidrs=["10.0.0.0/24"], ports=[80, 443])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({"target.local": ["10.0.0.7"]}))
    d = enf.check("http://target.local/login")
    assert d.allowed
    assert d.resolved_ips == ["10.0.0.7"]
    assert d.port == 80


def test_ip_literal_in_cidr():
    scope = ScopeDeclaration(cidrs=["192.168.0.0/16"], ports=[8080])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({}))
    assert enf.check("http://192.168.5.5:8080/").allowed


def test_out_of_scope_ip_denied():
    scope = ScopeDeclaration(cidrs=["10.0.0.0/24"], ports=[80])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({}))
    assert not enf.check("http://8.8.8.8/").allowed


def test_port_not_allowed():
    scope = ScopeDeclaration(domains=["target.local"], ports=[80])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({"target.local": ["10.0.0.7"]}))
    d = enf.check("https://target.local/")  # 443 not allowed
    assert not d.allowed
    assert "port" in d.reason


def test_excluded_domain():
    scope = ScopeDeclaration(domains=["target.local"], exclude_domains=["admin.target.local"])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({"admin.target.local": ["10.0.0.9"]}))
    assert not enf.check("http://admin.target.local/").allowed


def test_dns_rebind_to_excluded_ip_denied():
    # Domain is authorized, but it resolves to an excluded/internal address.
    scope = ScopeDeclaration(
        domains=["target.local"], ports=[80], exclude_cidrs=["169.254.0.0/16"]
    )
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({"target.local": ["169.254.169.254"]}))
    d = enf.check("http://target.local/")
    assert not d.allowed
    assert "excluded" in d.reason


def test_redirect_revalidation_rejects_leaving_scope():
    scope = ScopeDeclaration(domains=["target.local"], ports=[80])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({
        "target.local": ["10.0.0.7"], "evil.example": ["1.2.3.4"],
    }))
    d = enf.revalidate_redirect("http://target.local/", "http://evil.example/")
    assert not d.allowed
    assert "left scope" in d.reason


def test_enforce_raises():
    scope = ScopeDeclaration(cidrs=["10.0.0.0/24"], ports=[80])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({}))
    with pytest.raises(ScopeViolation):
        enf.enforce("http://8.8.8.8/")


def test_unresolvable_host_denied():
    scope = ScopeDeclaration(domains=["target.local"], ports=[80])
    enf = ScopeEnforcer(scope, resolver=fixed_resolver({}))
    assert not enf.check("http://target.local/").allowed
