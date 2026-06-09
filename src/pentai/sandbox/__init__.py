"""Sandbox subsystem (§6) — one persistent hardened container per session.

``run_python`` / ``run_bash`` execute via ``docker exec`` into a warm container
started by :class:`~pentai.sandbox.manager.SandboxManager`. The container is
hardened (cap-drop ALL, no-new-privileges, userns-remap, resource limits,
read-only root + writable /work) and its egress is filtered to authorized scope
only by a separate NET_ADMIN gateway whose network namespace it shares.
"""

from pentai.sandbox.egress import EgressPolicy
from pentai.sandbox.hardening import HardeningProfile
from pentai.sandbox.manager import ExecResult, SandboxManager

__all__ = ["SandboxManager", "ExecResult", "EgressPolicy", "HardeningProfile"]
