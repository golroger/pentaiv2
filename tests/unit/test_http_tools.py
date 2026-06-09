import httpx
import pytest

from fakes import make_context, mock_client
from pentai.scope.enforcer import ScopeViolation
from pentai.tools.http import http_request, scoped_request, summarize_response


def test_scoped_request_returns_response(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"server": "nginx"}, text="hello")

    ctx = make_context(tmp_path, http=mock_client(handler))
    response = scoped_request(ctx, "GET", "http://target.test/")
    assert response.status_code == 200


def test_in_scope_redirect_is_followed(tmp_path):
    def handler(request):
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "http://target.test/end"})
        return httpx.Response(200, text="arrived")

    ctx = make_context(tmp_path, http=mock_client(handler))
    response = scoped_request(ctx, "GET", "http://target.test/start")
    assert response.status_code == 200
    assert response.text == "arrived"


def test_redirect_leaving_scope_is_rejected(tmp_path):
    def handler(request):
        return httpx.Response(302, headers={"location": "http://evil.test/"})

    ctx = make_context(tmp_path, http=mock_client(handler))
    with pytest.raises(ScopeViolation):
        scoped_request(ctx, "GET", "http://target.test/redir")


def test_http_request_tool_summarizes(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"server": "Apache", "content-type": "text/html"},
                              text="<html>ok</html>")

    ctx = make_context(tmp_path, http=mock_client(handler))
    out = http_request(ctx, "http://target.test/")
    assert "HTTP 200" in out
    assert "server: Apache" in out
