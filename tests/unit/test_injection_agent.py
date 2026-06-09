import httpx

from fakes import FakeChatModel, ai_text, ai_tool_call, make_context, scripted_approval
from pentai.agents import SPECIALIST_FACTORIES
from pentai.agents.injection import injection_agent

ERROR_BODY = "<html>You have an error in your SQL syntax near ''</html>"
OK_BODY = "<html><body>" + "profile data " * 50 + "</body></html>"


def test_injection_registered():
    assert "injection" in SPECIALIST_FACTORIES
    assert SPECIALIST_FACTORIES["injection"]().name == "injection"


def test_injection_least_privilege_toolset():
    names = {t.name for t in injection_agent().tools}
    assert names == {"test_sqli", "http_request", "record_finding", "run_python", "run_bash"}
    # no recon/network tools leaked in (§9 least privilege)
    assert "crawl_website" not in names and "scan_ports" not in names


def test_injection_confirms_and_records(tmp_path):
    def handler(request):
        value = request.url.params.get("id", "")
        return httpx.Response(200, text=ERROR_BODY if value.endswith("'") else OK_BODY)

    agent = injection_agent()
    model = FakeChatModel([
        ai_tool_call("test_sqli", {"url": "http://target.test/item", "param": "id"}, call_id="t1"),
        ai_tool_call("record_finding", {
            "title": "SQLi in id", "vuln_class": "sqli",
            "affected_url": "http://target.test/item", "parameter": "id",
            "severity": "high", "confirmed": True, "evidence": "DB error leaked",
        }, call_id="t2"),
        ai_text("Confirmed SQLi on id; recorded."),
    ])
    ctx = make_context(tmp_path, http=mock(handler), agent="injection",
                       approval=scripted_approval(auto_approve=True))
    result = agent.run(model, ctx, "test id param")
    assert result.tool_calls == 2
    findings = ctx.blackboard.state.findings
    assert len(findings) == 1
    assert findings[0].vuln_class == "sqli" and findings[0].confirmed
    assert findings[0].agent == "injection"


def mock(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
