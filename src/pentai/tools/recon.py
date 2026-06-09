"""Recon tools (§9) — breadth-first surface discovery.

Every tool posts what it finds to the blackboard (URLs, forms, technologies,
services) so the orchestrator can fan out specialists over the surface map.
All HTTP goes through :func:`~pentai.tools.http.scoped_request` (scope +
throttle + redirect revalidation); port scanning runs nmap inside the session
sandbox with a connect scan (``-sT``), which needs no NET_RAW (§6).
"""

from __future__ import annotations

import re
import shlex
import socket
import ssl
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from pentai.blackboard.schema import (
    FormEntry,
    FormInput,
    ServiceEntry,
    TechnologyEntry,
    UrlEntry,
    url_signature,
)
from pentai.scope.enforcer import ScopeViolation
from pentai.tools.http import http_request, scoped_request
from pentai.tools.registry import spec


class _PageParser(HTMLParser):
    """Collects links and forms (stdlib only — deterministic, no extra deps)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {
                "action": a.get("action") or "",
                "method": a.get("method") or "GET",
                "enctype": a.get("enctype") or "",
                "inputs": [],
            }
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["inputs"].append(
                    {"name": name, "type": a.get("type") or ("text" if tag == "input" else tag),
                     "value": a.get("value") or ""}
                )

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def crawl_website(ctx, url: str, max_pages: int = 25) -> str:
    """Breadth-first same-host crawl posting URLs and forms to the blackboard."""
    seed_host = (urlsplit(url).hostname or "").lower()
    queue: deque[tuple[str, str]] = deque([(url, "")])
    seen = {url_signature(url)}
    pages = new_urls = new_forms = blocked = 0

    while queue and pages < max_pages:
        page_url, parent = queue.popleft()
        try:
            response = scoped_request(ctx, "GET", page_url)
        except ScopeViolation:
            blocked += 1
            continue
        pages += 1
        if ctx.blackboard.post(UrlEntry(
            url=page_url,
            status_code=response.status_code,
            content_type=response.headers.get("content-type", ""),
            source="crawl",
            parent_url=parent,
            discovered_by=ctx.agent,
        )):
            new_urls += 1

        if "html" not in response.headers.get("content-type", ""):
            continue
        parser = _PageParser()
        parser.feed(response.text)

        for form in parser.forms:
            action = urljoin(str(response.url), form["action"] or str(response.url))
            if ctx.blackboard.post(FormEntry(
                action=action,
                method=form["method"],
                inputs=[FormInput(**i) for i in form["inputs"]],
                enctype=form["enctype"],
                page_url=page_url,
                discovered_by=ctx.agent,
            )):
                new_forms += 1

        for href in parser.links:
            link = urljoin(str(response.url), href)
            parts = urlsplit(link)
            if parts.scheme not in ("http", "https"):
                continue
            if (parts.hostname or "").lower() != seed_host:
                continue  # crawl stays on the seed host; scope guards the rest
            sig = url_signature(link)
            if sig not in seen:
                seen.add(sig)
                queue.append((link, page_url))

    return (
        f"Crawl of {url}: visited {pages} pages, {new_urls} new URLs and "
        f"{new_forms} new forms posted to the blackboard"
        + (f", {blocked} links blocked by scope" if blocked else "")
        + f". {len(queue)} frontier URLs left unvisited (max_pages={max_pages})."
    )


_SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
)


def analyze_headers(ctx, url: str) -> str:
    """Report security headers and fingerprint the server stack from headers."""
    response = scoped_request(ctx, "GET", url)
    lines = [f"HTTP {response.status_code} — {response.url}", "Security headers:"]
    for name in _SECURITY_HEADERS:
        value = response.headers.get(name)
        lines.append(f"  {name}: {value}" if value else f"  {name}: MISSING")
    for header, category in (("server", "server"), ("x-powered-by", "language")):
        value = response.headers.get(header)
        if value:
            name, _, version = value.partition("/")
            ctx.blackboard.post(TechnologyEntry(
                name=name.strip(), version=version.split()[0] if version else "",
                category=category, evidence=f"{header}: {value}",
                source_url=str(response.url), discovered_by=ctx.agent,
            ))
            lines.append(f"{header}: {value}")
    return "\n".join(lines)


# (regex on body, name, category, version group or "")
_BODY_FINGERPRINTS = (
    (re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I), None, "cms"),
    (re.compile(r"wp-content|wp-includes", re.I), "WordPress", "cms"),
    (re.compile(r"/sites/default/files", re.I), "Drupal", "cms"),
    (re.compile(r"jquery[.-]?(\d[\d.]*)?(?:\.min)?\.js", re.I), "jQuery", "library"),
    (re.compile(r"angular(?:\.min)?\.js", re.I), "AngularJS", "library"),
)

_COOKIE_FINGERPRINTS = {
    "phpsessid": ("PHP", "language"),
    "jsessionid": ("Java", "language"),
    "asp.net_sessionid": ("ASP.NET", "framework"),
    "connect.sid": ("Express", "framework"),
    "laravel_session": ("Laravel", "framework"),
}


def detect_technologies(ctx, url: str) -> str:
    """Fingerprint server / framework / CMS / JS libraries; post to blackboard."""
    response = scoped_request(ctx, "GET", url)
    found: list[str] = []

    def post(name: str, category: str, evidence: str, version: str = ""):
        ctx.blackboard.post(TechnologyEntry(
            name=name, version=version, category=category, evidence=evidence,
            source_url=str(response.url), discovered_by=ctx.agent,
        ))
        found.append(f"{name}{' ' + version if version else ''} ({category}; {evidence})")

    for header, category in (("server", "server"), ("x-powered-by", "language")):
        value = response.headers.get(header)
        if value:
            name, _, version = value.partition("/")
            post(name.strip(), category, f"{header}: {value}", version.split()[0] if version else "")

    for cookie_header in response.headers.get_list("set-cookie"):
        cookie_name = cookie_header.split("=", 1)[0].strip().lower()
        if cookie_name in _COOKIE_FINGERPRINTS:
            name, category = _COOKIE_FINGERPRINTS[cookie_name]
            post(name, category, f"cookie: {cookie_name}")

    body = response.text or ""
    for pattern, name, category in _BODY_FINGERPRINTS:
        match = pattern.search(body)
        if match:
            if name is None:  # generator meta tag carries its own name
                generator = match.group(1)
                gen_name, _, gen_version = generator.partition(" ")
                post(gen_name, category, "meta generator", gen_version)
            else:
                version = match.group(1) if pattern.groups else ""
                post(name, category, f"body match: {match.group(0)[:60]}", version or "")

    return ("Technologies detected:\n" + "\n".join(f"- {f}" for f in found)) if found \
        else "No technologies fingerprinted from headers, cookies, or body."


def analyze_ssl(ctx, url: str) -> str:
    """TLS version, cipher, and certificate details for an https endpoint."""
    parts = urlsplit(url if "://" in url else f"https://{url}")
    if parts.scheme != "https":
        return f"{url} is not an https URL; nothing to analyze."
    host, port = parts.hostname or "", parts.port or 443

    ctx.throttle.wait()

    def connect(context: ssl.SSLContext):
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version(), tls.cipher(), tls.getpeercert()

    try:
        version, cipher, cert = connect(ssl.create_default_context())
        verified = True
    except ssl.SSLCertVerificationError:
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        version, cipher, cert = connect(unverified)
        verified = False
    except OSError as exc:
        return f"TLS connection to {host}:{port} failed: {exc}"

    lines = [
        f"TLS endpoint {host}:{port}",
        f"protocol: {version}, cipher: {cipher[0] if cipher else 'unknown'}",
        f"certificate verification: {'OK' if verified else 'FAILED (self-signed or invalid chain)'}",
    ]
    if cert:
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        lines.append(f"subject CN: {subject.get('commonName', '?')}, issuer: {issuer.get('commonName', '?')}")
        lines.append(f"valid until: {cert.get('notAfter', '?')}")
    return "\n".join(lines)


_COMMON_PATHS = (
    "robots.txt", "sitemap.xml", ".git/HEAD", ".env", "admin/", "administrator/",
    "login.php", "login/", "dashboard/", "phpinfo.php", "info.php", "config.php",
    "backup/", "backups/", "uploads/", "files/", "images/", "api/", "api/v1/",
    "server-status", "phpmyadmin/", "setup.php", "install/", "test/", "tmp/",
    "console", "actuator/health", ".well-known/security.txt", "swagger-ui.html",
)

_INTERESTING_STATUS = {200, 204, 301, 302, 401, 403, 500}


def fuzz_directories(ctx, url: str, paths: list[str] | None = None) -> str:
    """Probe common hidden paths; interesting hits land on the blackboard."""
    base = url if url.endswith("/") else url + "/"
    hits: list[str] = []
    for path in paths or _COMMON_PATHS:
        probe = urljoin(base, path)
        response = scoped_request(ctx, "GET", probe, follow_redirects=False)
        if response.status_code in _INTERESTING_STATUS:
            hits.append(f"{response.status_code} {probe}")
            ctx.blackboard.post(UrlEntry(
                url=probe, status_code=response.status_code,
                content_type=response.headers.get("content-type", ""),
                source="fuzz", parent_url=url, discovered_by=ctx.agent,
            ))
    return ("Interesting paths found:\n" + "\n".join(f"- {h}" for h in hits)) if hits \
        else "No interesting paths found in the wordlist."


# nmap grepable: "80/open/tcp//http//Apache httpd 2.4.7/"
_NMAP_PORT = re.compile(r"(\d+)/open/(tcp|udp)//([^/]*)//([^/]*)/")


def scan_ports(ctx, host: str, ports: str = "") -> str:
    """nmap connect scan (-sT, no NET_RAW) inside the sandbox; posts services."""
    if ctx.sandbox is None:
        return "Port scanning requires the session sandbox, which is not available."
    port_flag = f"-p {shlex.quote(ports)}" if ports else "--top-ports 100"
    result = ctx.sandbox.run_bash(
        f"nmap -sT -Pn {port_flag} -sV --version-light -oG - {shlex.quote(host)}"
    )
    if not result.ok:
        return f"nmap failed (exit {result.exit_code}): {result.stderr[:500]}"

    services: list[str] = []
    for port, protocol, service, product in _NMAP_PORT.findall(result.stdout):
        ctx.blackboard.post(ServiceEntry(
            host=host, port=int(port), protocol=protocol,
            service=service, product=product, discovered_by=ctx.agent,
        ))
        services.append(f"{port}/{protocol} {service} {product}".strip())
    return ("Open services on " + host + ":\n" + "\n".join(f"- {s}" for s in services)) if services \
        else f"No open ports found on {host} (scanned {ports or 'top 100'})."


# ---- least-privilege tool subset for the recon specialist (§9) ----

HTTP_REQUEST = spec(
    "http_request",
    "Send one HTTP request to an in-scope URL and get status, headers, and body excerpt.",
    {"url": {"type": "string"}, "method": {"type": "string", "default": "GET"},
     "params": {"type": "object"}, "data": {"type": "object"}, "headers": {"type": "object"}},
    ["url"], http_request, target_arg="url",
)

RECON_TOOLS = [
    spec(
        "crawl_website",
        "Breadth-first crawl of a site: discovers URLs and forms and posts them to the blackboard.",
        {"url": {"type": "string"}, "max_pages": {"type": "integer", "default": 25}},
        ["url"], crawl_website, target_arg="url",
    ),
    spec(
        "analyze_headers",
        "Inspect HTTP response headers: security headers present/missing, server fingerprint.",
        {"url": {"type": "string"}}, ["url"], analyze_headers, target_arg="url",
    ),
    spec(
        "detect_technologies",
        "Fingerprint server, framework, CMS, and JS libraries from headers, cookies, and body.",
        {"url": {"type": "string"}}, ["url"], detect_technologies, target_arg="url",
    ),
    spec(
        "analyze_ssl",
        "Inspect the TLS configuration and certificate of an https endpoint.",
        {"url": {"type": "string"}}, ["url"], analyze_ssl, target_arg="url",
    ),
    spec(
        "fuzz_directories",
        "Probe common hidden paths (admin panels, backups, VCS leftovers) on a base URL.",
        {"url": {"type": "string"}, "paths": {"type": "array", "items": {"type": "string"}}},
        ["url"], fuzz_directories, target_arg="url",
    ),
    spec(
        "scan_ports",
        "nmap connect scan of an in-scope host inside the sandbox; posts open services.",
        {"host": {"type": "string"}, "ports": {"type": "string", "description": "e.g. '80,443,8080' (default: top 100)"}},
        ["host"], scan_ports, target_arg="host",
    ),
    HTTP_REQUEST,
]
