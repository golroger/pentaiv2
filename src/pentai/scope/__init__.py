"""Scope subsystem (§5) — the single, centralized authorization source.

One :class:`~pentai.scope.model.ScopeDeclaration` is consumed by *both* the
app-layer :class:`~pentai.scope.enforcer.ScopeEnforcer` (checked before every
tool dispatch) and the sandbox egress filter (``pentai.sandbox.egress``), so the
two boundaries can never diverge.
"""

from pentai.scope.attestation import Attestation, AttestationRecord
from pentai.scope.audit import AuditLog
from pentai.scope.enforcer import Decision, ScopeEnforcer, ScopeViolation
from pentai.scope.model import ScopeDeclaration

__all__ = [
    "ScopeDeclaration",
    "ScopeEnforcer",
    "Decision",
    "ScopeViolation",
    "Attestation",
    "AttestationRecord",
    "AuditLog",
]
