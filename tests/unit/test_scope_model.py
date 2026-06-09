from pentai.scope.model import ScopeDeclaration


def test_parse_directives_and_defaults():
    decl = ScopeDeclaration.parse_lines([
        "domain example.com",
        "cidr 10.0.0.0/24",
        "ip 192.168.1.10",
        "port 80,443,8080-8082",
        "exclude admin.example.com",
        "exclude 10.0.0.5",
        "# a comment",
        "",
    ])
    assert "example.com" in decl.domains
    assert "10.0.0.0/24" in decl.cidrs
    assert "192.168.1.10/32" in decl.cidrs
    assert decl.ports == [80, 443, 8080, 8081, 8082]
    assert "admin.example.com" in decl.exclude_domains
    assert "10.0.0.5/32" in decl.exclude_cidrs


def test_bare_line_inference():
    decl = ScopeDeclaration.parse_lines(["juice.local", "172.16.0.0/16"])
    assert "juice.local" in decl.domains
    assert "172.16.0.0/16" in decl.cidrs


def test_default_ports_when_unspecified():
    decl = ScopeDeclaration.parse_lines(["example.com"])
    assert decl.ports == [80, 443]


def test_subdomain_matching():
    decl = ScopeDeclaration(domains=["example.com"], include_subdomains=True)
    assert decl.is_domain_authorized("api.example.com")
    assert decl.is_domain_authorized("example.com")
    assert not decl.is_domain_authorized("notexample.com")


def test_subdomain_disabled():
    decl = ScopeDeclaration(domains=["example.com"], include_subdomains=False)
    assert not decl.is_domain_authorized("api.example.com")
