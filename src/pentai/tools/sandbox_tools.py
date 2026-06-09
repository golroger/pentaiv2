"""Sandbox execution tools (§6, §9, §10).

``run_bash`` / ``run_python`` let a specialist run code as the last link of a
fallback chain (§10) — a custom SQLi loop, sqlmap, a bespoke probe. They are
**destructive** (risk registry) so every call takes tactical approval, and they
execute ONLY inside the hardened session container (§6), never on the host:
the tool refuses if no sandbox is attached.

Egress from the sandbox is already allow-only-scope at the gateway, so even a
hallucinated ``curl out-of-scope`` dies at the boundary — these tools do not
re-implement scope themselves (there is no single URL argument to check).
"""

from __future__ import annotations

from pentai.tools.registry import spec

_MAX_OUTPUT = 4000


def _format(label: str, result) -> str:
    out = (result.stdout or "").strip()
    err = (result.stderr or "").strip()
    parts = [f"{label} exited {result.exit_code}"]
    if out:
        parts.append(f"stdout:\n{out[:_MAX_OUTPUT]}")
    if err:
        parts.append(f"stderr:\n{err[:_MAX_OUTPUT]}")
    if not out and not err:
        parts.append("(no output)")
    return "\n".join(parts)


def run_bash(ctx, script: str) -> str:
    """Run a bash script inside the session sandbox (unprivileged agent user)."""
    if ctx.sandbox is None:
        return "run_bash requires the session sandbox, which is not available."
    return _format("bash", ctx.sandbox.run_bash(script))


def run_python(ctx, code: str) -> str:
    """Run Python code inside the session sandbox."""
    if ctx.sandbox is None:
        return "run_python requires the session sandbox, which is not available."
    return _format("python", ctx.sandbox.run_python(code))


RUN_BASH = spec(
    "run_bash",
    "Run a bash script inside the hardened sandbox (egress is restricted to scope). "
    "Use for tools like sqlmap or custom probes when built-in tools are exhausted.",
    {"script": {"type": "string"}}, ["script"], run_bash,
)

RUN_PYTHON = spec(
    "run_python",
    "Run Python code inside the hardened sandbox for a custom probe or exploit loop.",
    {"code": {"type": "string"}}, ["code"], run_python,
)
