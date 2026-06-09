"""Authentication attack tools (§9, §10, §12).

``brute_force_login`` drives a small credential list against an HTTP login form
and detects success by divergence from a known-failure baseline. It is
**destructive** (risk registry → always tactical approval) and **lockout-aware**
(§12): it stops the moment responses signal account lockout or rate limiting,
rather than hammering a live account into a worse state.

Throttling (§12) applies to every attempt through the shared HTTP layer, so the
attempt rate already respects the operator's configured limit.
"""

from __future__ import annotations

import difflib

from pentai.tools.http import scoped_request
from pentai.tools.registry import spec

_DEFAULT_USERNAMES = ["admin", "administrator", "root", "user", "test"]
_DEFAULT_PASSWORDS = ["admin", "password", "123456", "letmein", "root", "test", "password123"]

_LOCKOUT_SIGNATURES = (
    "locked", "too many", "temporarily disabled", "try again later",
    "rate limit", "account is locked", "exceeded",
)

_MAX_ATTEMPTS = 25  # hard cap regardless of list size


def _attempt(ctx, url, user_field, pass_field, username, password, extra):
    body = dict(extra or {})
    body[user_field] = username
    body[pass_field] = password
    return scoped_request(ctx, "POST", url, data=body, follow_redirects=False)


def brute_force_login(ctx, url: str, user_field: str = "username",
                      pass_field: str = "password",
                      usernames: list[str] | None = None,
                      passwords: list[str] | None = None,
                      extra_fields: dict | None = None,
                      failure_text: str = "") -> str:
    """Try a small credential list against a login form; lockout-aware."""
    usernames = usernames or _DEFAULT_USERNAMES
    passwords = passwords or _DEFAULT_PASSWORDS

    # Baseline: a deliberately-wrong login to learn what failure looks like.
    baseline = _attempt(ctx, url, user_field, pass_field,
                        "pentai_nouser", "pentai_nopass", extra_fields)
    fail_body = baseline.text or ""
    fail_status = baseline.status_code

    attempts = 0
    for username in usernames:
        for password in passwords:
            if attempts >= _MAX_ATTEMPTS:
                return (f"Stopped after {attempts} attempts (cap) without confirming "
                        f"credentials on {url}.")
            attempts += 1
            resp = _attempt(ctx, url, user_field, pass_field, username, password, extra_fields)
            body = resp.text or ""

            if any(sig in body.lower() for sig in _LOCKOUT_SIGNATURES) or resp.status_code == 429:
                return (f"LOCKOUT detected after {attempts} attempt(s) on {url} "
                        f"(status {resp.status_code}). Stopping to avoid harming the account. "
                        f"This itself is worth noting; consider record_finding only if the "
                        f"lockout threshold is abnormally low.")

            # Success heuristics: a redirect away from the form, a different
            # status, or a response that no longer resembles the failure page.
            looks_like_success = (
                resp.is_redirect
                or resp.status_code != fail_status
                or (failure_text and failure_text.lower() not in body.lower())
                or difflib.SequenceMatcher(None, fail_body, body).ratio() < 0.85
            )
            if looks_like_success:
                return (
                    f"CREDENTIALS FOUND on {url}: {user_field}={username!r} "
                    f"{pass_field}={password!r} (attempt {attempts}).\n"
                    f"success signal: HTTP {resp.status_code}"
                    + (", redirect" if resp.is_redirect else "")
                    + ". record_finding with vuln_class='weak_credentials', confirmed=true, high severity."
                )

    return (f"No valid credentials found on {url} after {attempts} attempt(s) with the "
            f"supplied lists. Consider a larger wordlist via run_bash hydra, or a different "
            f"username field.")


BRUTE_FORCE_LOGIN = spec(
    "brute_force_login",
    "Try a small credential list against an HTTP login form (POST). Detects "
    "success by divergence from a failed-login baseline and STOPS on lockout. "
    "Destructive: requires approval.",
    {"url": {"type": "string"},
     "user_field": {"type": "string", "default": "username"},
     "pass_field": {"type": "string", "default": "password"},
     "usernames": {"type": "array", "items": {"type": "string"}},
     "passwords": {"type": "array", "items": {"type": "string"}},
     "extra_fields": {"type": "object", "description": "other hidden/required form fields"},
     "failure_text": {"type": "string", "description": "text present on a failed login, if known"}},
    ["url"], brute_force_login, target_arg="url",
)
