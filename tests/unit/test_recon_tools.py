import httpx

from fakes import FakeSandbox, make_context, mock_client
from pentai.tools.recon import (
    crawl_website,
    detect_technologies,
    fuzz_directories,
    scan_ports,
)

HOME = """
<html><body>
  <a href="/about">About</a>
  <a href="/login">Login</a>
  <a href="http://evil.test/x">offsite</a>
  <form action="/auth" method="post">
    <input name="user" type="text">
    <input name="pass" type="password">
  </form>
</body></html>
"""


def test_crawl_posts_urls_and_forms(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"content-type": "text/html"}, text=HOME)

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = crawl_website(ctx, "http://target.test/", max_pages=5)
    urls = [u.url for u in ctx.blackboard.state.urls]
    forms = ctx.blackboard.state.forms
    assert "http://target.test/" in urls
    assert any(u.endswith("/about") for u in urls)
    assert not any("evil.test" in u for u in urls)  # offsite link not enqueued
    assert forms and forms[0].method == "POST"
    assert {i.name for i in forms[0].inputs} == {"user", "pass"}
    assert "posted to the blackboard" in out


def test_detect_technologies_from_headers_and_cookies(tmp_path):
    def handler(request):
        return httpx.Response(
            200,
            headers=[("server", "Apache/2.4.7"), ("x-powered-by", "PHP/7.4"),
                     ("set-cookie", "PHPSESSID=abc; path=/"), ("content-type", "text/html")],
            text="<html></html>",
        )

    ctx = make_context(tmp_path, http=mock_client(handler))
    detect_technologies(ctx, "http://target.test/")
    techs = {(t.name, t.category) for t in ctx.blackboard.state.technologies}
    assert ("Apache", "server") in techs
    assert ("PHP", "language") in techs


def test_fuzz_directories_posts_interesting_hits(tmp_path):
    def handler(request):
        code = 200 if request.url.path == "/robots.txt" else 404
        return httpx.Response(code, text="")

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = fuzz_directories(ctx, "http://target.test/", paths=["robots.txt", "missing/"])
    assert "robots.txt" in out
    assert [u.url for u in ctx.blackboard.state.urls] == ["http://target.test/robots.txt"]


def test_scan_ports_parses_nmap_and_posts_services(tmp_path):
    grepable = (
        "# Nmap 7.9 scan\n"
        "Host: 172.30.0.10 ()\tPorts: "
        "80/open/tcp//http//Apache httpd 2.4.7/, 3306/open/tcp//mysql//MySQL/\n"
    )
    sandbox = FakeSandbox(stdout=grepable)
    ctx = make_context(tmp_path, sandbox=sandbox)
    out = scan_ports(ctx, "172.30.0.10")
    ports = {(s.port, s.service) for s in ctx.blackboard.state.services}
    assert (80, "http") in ports and (3306, "mysql") in ports
    assert "-sT" in sandbox.commands[0]  # connect scan, no NET_RAW
    assert "Open services" in out


def test_scan_ports_without_sandbox(tmp_path):
    ctx = make_context(tmp_path, sandbox=None)
    assert "requires the session sandbox" in scan_ports(ctx, "172.30.0.10")
