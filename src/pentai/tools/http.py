"""Scope-enforced HTTP (§5, §12).

:func:`scoped_request` is the single choke point for all outbound HTTP from
tools: it enforces scope on the URL, throttles, follows redirects manually so
**every hop is revalidated** (a redirect leaving scope is rejected, closing
the redirect scope-escape), and audits each decision.
"""

from __future__ import annotations

import httpx

from pentai.scope.enforcer import ScopeViolation

MAX_REDIRECTS = 5

_INTERESTING_HEADERS = (
    "server", "x-powered-by", "content-type", "set-cookie", "location",
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "x-xss-protection", "access-control-allow-origin", "www-authenticate",
)


def scoped_request(
    ctx,
    method: str,
    url: str,
    *,
    params: dict | None = None,
    data: dict | None = None,
    headers: dict | None = None,
    follow_redirects: bool = True,
) -> httpx.Response:
    """One scope-checked, throttled HTTP exchange. Raises ScopeViolation."""
    decision = ctx.scope.enforce(url)
    if ctx.audit:
        ctx.audit.record_decision(decision, tool="http", agent=ctx.agent)

    ctx.throttle.wait()
    response = ctx.client().request(method, url, params=params, data=data, headers=headers)

    hops = 0
    while follow_redirects and response.is_redirect and hops < MAX_REDIRECTS:
        location = response.headers.get("location", "")
        next_url = str(response.next_request.url) if response.next_request else location
        decision = ctx.scope.revalidate_redirect(url, next_url)
        if ctx.audit:
            ctx.audit.record_decision(decision, tool="http_redirect", agent=ctx.agent)
        if not decision.allowed:
            raise ScopeViolation(decision)
        url = next_url
        ctx.throttle.wait()
        response = ctx.client().request("GET", next_url, headers=headers)
        hops += 1
    return response


def inject_param(ctx, url: str, method: str, param: str, value: str,
                 data: dict | None = None, *, follow_redirects: bool = False) -> httpx.Response:
    """One scope-checked request with ``value`` placed in ``param``.

    Query parameter for GET, body field for POST; other fields in ``data`` are
    carried through. Shared by the SQLi / XSS / open-redirect probes so their
    request shaping stays identical.
    """
    method = method.upper()
    fields = dict(data or {})
    fields[param] = value
    if method == "POST":
        return scoped_request(ctx, "POST", url, data=fields, follow_redirects=follow_redirects)
    return scoped_request(ctx, "GET", url, params=fields, follow_redirects=follow_redirects)


def summarize_response(response: httpx.Response, *, body_chars: int = 2000) -> str:
    lines = [f"HTTP {response.status_code} {response.reason_phrase} — {response.url}"]
    for name in _INTERESTING_HEADERS:
        if name in response.headers:
            lines.append(f"{name}: {response.headers[name]}")
    body = response.text or ""
    if body:
        lines.append("")
        lines.append(body[:body_chars])
        if len(body) > body_chars:
            lines.append(f"... [body truncated, {len(body)} chars total]")
    return "\n".join(lines)


def http_request(
    ctx,
    url: str,
    method: str = "GET",
    params: dict | None = None,
    data: dict | None = None,
    headers: dict | None = None,
) -> str:
    """Generic probe: one request with redirect revalidation, summarized."""
    response = scoped_request(
        ctx, method.upper(), url, params=params, data=data, headers=headers
    )
    return summarize_response(response)
