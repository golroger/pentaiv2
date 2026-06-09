"""Network / service tools (§6, §9, §10).

The network specialist works the non-HTTP surface recon mapped (open services).
``brute_force_service`` runs **Hydra inside the sandbox** (pre-installed in the
base image) against a service; ``install_package`` provisions a tool that is
not already present. Both are **destructive** (risk registry → tactical
approval) and require the session sandbox — they never touch the host (§6), and
the sandbox's egress is already allow-only-scope at the gateway.
"""

from __future__ import annotations

import re
import shlex

from pentai.tools.registry import spec

_DEFAULT_USERS = ["admin", "root", "user"]
_DEFAULT_PASSES = ["admin", "root", "password", "123456", "toor"]

# Hydra success line: "[22][ssh] host: 172.30.0.10   login: root   password: toor"
_HYDRA_HIT = re.compile(r"\[\d+\]\[(\w+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S+)")


def brute_force_service(ctx, host: str, service: str, port: int = 0,
                        usernames: list[str] | None = None,
                        passwords: list[str] | None = None) -> str:
    """Hydra credential attack against a service (ssh, ftp, mysql, ...)."""
    if ctx.sandbox is None:
        return "brute_force_service requires the session sandbox, which is not available."
    users = usernames or _DEFAULT_USERS
    passes = passwords or _DEFAULT_PASSES

    # Write the wordlists in /work, then run Hydra against them.
    users_blob = "\n".join(users)
    passes_blob = "\n".join(passes)
    port_flag = f"-s {int(port)} " if port else ""
    script = (
        f"printf %s {shlex.quote(users_blob)} > users.txt && "
        f"printf %s {shlex.quote(passes_blob)} > passes.txt && "
        f"hydra -L users.txt -P passes.txt -f -o hydra.out "
        f"{port_flag}{shlex.quote(host)} {shlex.quote(service)} 2>&1; "
        f"cat hydra.out 2>/dev/null"
    )
    result = ctx.sandbox.run_bash(script)
    output = result.stdout or ""

    hits = _HYDRA_HIT.findall(output)
    if hits:
        lines = [f"{svc} {h}: {login}/{pw}" for svc, h, login, pw in hits]
        return (
            f"SERVICE CREDENTIALS FOUND on {host} ({service}):\n"
            + "\n".join(f"- {line}" for line in lines)
            + "\nrecord_finding with vuln_class='weak_service_credentials', confirmed=true, high severity."
        )
    if not result.ok and "hydra" not in output.lower():
        return f"hydra failed (exit {result.exit_code}): {(result.stderr or output)[:400]}"
    return (f"No credentials found for {service} on {host} with the supplied lists. "
            f"Try a larger wordlist or confirm the service is reachable with run_bash.")


def install_package(ctx, kind: str, name: str) -> str:
    """Install an apt or pip package into the sandbox (egress is scope-bound)."""
    if ctx.sandbox is None:
        return "install_package requires the session sandbox, which is not available."
    kind = kind.lower()
    if kind == "apt":
        result = ctx.sandbox.install_apt(name)
    elif kind == "pip":
        result = ctx.sandbox.install_pip(name)
    else:
        return f"unknown package kind {kind!r}; use 'apt' or 'pip'."
    if result.ok:
        return (f"Installed {kind} package {name!r} into the sandbox. "
                f"Ask the operator to promote it to the capability store to keep it across sessions.")
    return f"Failed to install {kind} {name!r} (exit {result.exit_code}): {(result.stderr or '')[:300]}"


BRUTE_FORCE_SERVICE = spec(
    "brute_force_service",
    "Run Hydra in the sandbox against a network service (ssh/ftp/mysql/...) with "
    "a small credential list. Destructive: requires approval and the sandbox.",
    {"host": {"type": "string"}, "service": {"type": "string"},
     "port": {"type": "integer", "description": "non-default port, if any"},
     "usernames": {"type": "array", "items": {"type": "string"}},
     "passwords": {"type": "array", "items": {"type": "string"}}},
    ["host", "service"], brute_force_service, target_arg="host",
)

INSTALL_PACKAGE = spec(
    "install_package",
    "Install an apt or pip package into the sandbox when a needed tool is "
    "missing. Destructive: requires approval.",
    {"kind": {"type": "string", "enum": ["apt", "pip"]}, "name": {"type": "string"}},
    ["kind", "name"], install_package,
)
