import httpx

from fakes import make_context, mock_client
# Aliased: pytest would otherwise collect the imported `test_sqli` as a test.
from pentai.tools.offensive import record_finding
from pentai.tools.offensive import test_sqli as run_sqli

TRUE_BODY = "<html><body>" + "Welcome user, here is your profile. " * 40 + "</body></html>"
FALSE_BODY = "<html><body>No results found.</body></html>"
ERROR_BODY = "<html>You have an error in your SQL syntax near '''' at line 1</html>"


def _qs(request):
    from urllib.parse import parse_qs
    return parse_qs(request.url.query.decode())


def test_sqli_detects_error_based(tmp_path):
    def handler(request):
        q = _qs(request)
        value = q.get("id", [""])[0]
        if value.endswith("'"):
            return httpx.Response(200, text=ERROR_BODY)
        return httpx.Response(200, text=TRUE_BODY)

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = run_sqli(ctx, "http://target.test/item", "id")
    assert "CONFIRMED (error-based)" in out
    assert "SQL syntax" in out


def test_sqli_detects_boolean_blind(tmp_path):
    def handler(request):
        q = _qs(request)
        value = q.get("id", [""])[0]
        if value.endswith("'"):  # error probe: no DB error leaks here
            return httpx.Response(200, text=TRUE_BODY)
        if "1'='2" in value:  # FALSE branch
            return httpx.Response(200, text=FALSE_BODY)
        return httpx.Response(200, text=TRUE_BODY)  # baseline + TRUE branch

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = run_sqli(ctx, "http://target.test/item", "id")
    assert "CONFIRMED (boolean-blind)" in out


def test_sqli_reports_clean_parameter(tmp_path):
    def handler(request):
        return httpx.Response(200, text=TRUE_BODY)  # identical response always

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = run_sqli(ctx, "http://target.test/item", "id")
    assert "No SQLi detected" in out
    assert "fallback" in out or "different parameter" in out


def test_sqli_post_form(tmp_path):
    from urllib.parse import parse_qs
    seen = {}

    def handler(request):
        assert request.method == "POST"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        seen["form"] = form
        user = form.get("user", "")
        if user.endswith("'"):  # error probe: no DB error here
            return httpx.Response(200, text=TRUE_BODY)
        if "1'='2" in user:  # FALSE branch
            return httpx.Response(200, text=FALSE_BODY)
        return httpx.Response(200, text=TRUE_BODY)

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = run_sqli(ctx, "http://target.test/login", "user", method="POST",
                    data={"pass": "x"})
    assert seen["form"]["pass"] == "x"  # other form fields are carried through
    assert "CONFIRMED (boolean-blind)" in out


def test_record_finding_writes_to_blackboard(tmp_path):
    ctx = make_context(tmp_path)
    out = record_finding(
        ctx, title="SQLi in id", vuln_class="sqli",
        affected_url="http://target.test/item?id=1", parameter="id",
        severity="high", confirmed=True, evidence="DB error leaked",
    )
    assert "Recorded confirmed high finding" in out
    findings = ctx.blackboard.state.findings
    assert len(findings) == 1
    assert findings[0].confirmed and findings[0].agent == "recon"
