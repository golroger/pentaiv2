"""Client-side web tools (§9, §10, §12).

The client-side specialist's toolset: reflected-XSS detection, CSRF protection
assessment, and open-redirect detection. All are **non-destructive** (§12) —
they observe reflection and response headers, they never execute a payload or
follow a malicious redirect (``follow_redirects=False`` throughout). Each
returns evidence text; the specialist decides whether to ``record_finding``.
"""

from __future__ import annotations

import re

from pentai.tools.http import inject_param, scoped_request
from pentai.tools.recon import _PageParser
from pentai.tools.registry import spec

# Unique marker carrying HTML-significant characters. If it comes back verbatim
# (unescaped), the parameter reflects into the page without output encoding.
_XSS_MARKER = "pentaiXSS9137"
_XSS_PAYLOAD = f"<svg/onload=alert('{_XSS_MARKER}')>"
_ENCODED_HINTS = (f"&lt;svg", f"&#60;svg", f"%3Csvg")

# Token-like hidden field names that indicate CSRF protection.
_CSRF_TOKEN_NAMES = re.compile(r"(csrf|xsrf|token|authenticity|nonce|_token|verif)", re.I)

# External canary host for open-redirect probes (never actually visited).
_REDIRECT_CANARY = "pentai-canary.example"


def test_xss(ctx, url: str, param: str, method: str = "GET",
             data: dict | None = None) -> str:
    """Probe ``param`` for reflected XSS by checking unescaped reflection."""
    response = inject_param(ctx, url, method, param, _XSS_PAYLOAD, data)
    body = response.text or ""

    if _XSS_PAYLOAD in body:
        return (
            f"XSS CONFIRMED (reflected, unescaped) on {param} [{method.upper()}] at {url}\n"
            f"payload reflected verbatim: {_XSS_PAYLOAD!r}\n"
            f"The injected markup is returned without output encoding. "
            f"record_finding with vuln_class='xss_reflected', confirmed=true."
        )
    if _XSS_MARKER in body:
        encoded = next((h for h in _ENCODED_HINTS if h in body), "")
        return (
            f"Parameter {param} reflects input but the payload was encoded"
            + (f" (saw {encoded!r})" if encoded else "")
            + ". Output encoding appears to neutralize the markup — not confirmed. "
            "Try a different context (attribute, JS string) or another parameter."
        )
    return (
        f"No reflection of {param} [{method.upper()}] at {url}. "
        "Try the form action URL, another parameter, or a DOM-sink context."
    )


def check_csrf(ctx, url: str) -> str:
    """Assess CSRF protection on the state-changing forms of a page."""
    response = scoped_request(ctx, "GET", url)
    parser = _PageParser()
    parser.feed(response.text or "")

    post_forms = [f for f in parser.forms if (f["method"] or "GET").upper() == "POST"]
    if not post_forms:
        return f"No state-changing (POST) forms found at {url}; CSRF not applicable here."

    samesite = "samesite" in response.headers.get("set-cookie", "").lower()
    unprotected = []
    for form in post_forms:
        names = [i["name"] for i in form["inputs"]]
        if not any(_CSRF_TOKEN_NAMES.search(n or "") for n in names):
            unprotected.append(form.get("action") or url)

    if unprotected:
        return (
            f"Potential CSRF: {len(unprotected)} POST form(s) at {url} have no anti-CSRF "
            f"token field; SameSite cookie attribute {'present' if samesite else 'absent'}.\n"
            f"affected actions: {', '.join(unprotected)}\n"
            "Verify the request succeeds cross-origin before recording; "
            "vuln_class='csrf'."
        )
    return f"All {len(post_forms)} POST form(s) at {url} carry an anti-CSRF token field."


def check_open_redirect(ctx, url: str, param: str, method: str = "GET",
                        data: dict | None = None) -> str:
    """Probe a redirect ``param`` for open redirect to an external host."""
    payload = f"https://{_REDIRECT_CANARY}/"
    response = inject_param(ctx, url, method, param, payload, data, follow_redirects=False)
    location = response.headers.get("location", "")

    if response.is_redirect and _REDIRECT_CANARY in location:
        return (
            f"OPEN REDIRECT CONFIRMED on {param} [{method.upper()}] at {url}\n"
            f"HTTP {response.status_code}, Location: {location}\n"
            f"The canary host is reflected into the redirect target. "
            f"record_finding with vuln_class='open_redirect', confirmed=true."
        )
    if _REDIRECT_CANARY in (response.text or ""):
        return (
            f"Parameter {param} reflects the redirect value into the body but no "
            f"Location redirect was issued. Possibly a client-side redirect — inspect manually."
        )
    return (
        f"No open redirect on {param} [{method.upper()}] at {url} "
        f"(status {response.status_code}, Location: {location or 'none'}). "
        "Try parameters named url/next/return/dest/redirect."
    )


TEST_XSS = spec(
    "test_xss",
    "Non-destructively probe one parameter for reflected XSS (checks for "
    "unescaped reflection of an injected marker). Returns evidence; does not record.",
    {"url": {"type": "string"}, "param": {"type": "string"},
     "method": {"type": "string", "default": "GET"},
     "data": {"type": "object", "description": "other form/query fields"}},
    ["url", "param"], test_xss, target_arg="url",
)

CHECK_CSRF = spec(
    "check_csrf",
    "Assess whether the POST forms on a page carry anti-CSRF tokens and whether "
    "cookies are SameSite. Returns an assessment; does not record.",
    {"url": {"type": "string"}}, ["url"], check_csrf, target_arg="url",
)

CHECK_OPEN_REDIRECT = spec(
    "check_open_redirect",
    "Probe a redirect parameter for open redirect to an external host "
    "(inspects the Location header; never follows it).",
    {"url": {"type": "string"}, "param": {"type": "string"},
     "method": {"type": "string", "default": "GET"},
     "data": {"type": "object"}},
    ["url", "param"], check_open_redirect, target_arg="url",
)
