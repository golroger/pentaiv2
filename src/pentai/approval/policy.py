"""Approval policy (§2) — pure decision logic, no IO.

Decides which requests can be auto-approved (safe tactical actions, the
explicit yolo opt-in, or a prior per-action session grant) and which must go
to the human. Keeping this free of IO lets the same policy drive the Rich
prompt today and a LangGraph ``interrupt()`` prompter in Phase 3.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from pentai.approval.risk import RiskLevel
from pentai.config import Settings

ApprovalKind = Literal["strategic", "tactical"]
Verdict = Literal["approve", "skip", "approve_all", "quit"]

# A session grant covers exactly one (kind, action) pair — "stop asking about
# run_bash" — never everything; a blanket grant is the separate yolo opt-in.
Grant = tuple[str, str]


class ApprovalRequest(BaseModel):
    """One action awaiting an approval decision."""

    kind: ApprovalKind
    action: str  # tool name (tactical) or specialist name (strategic)
    agent: str = ""  # who is asking (orchestrator / specialist)
    detail: str = ""  # human-readable: command text, dispatch rationale, target
    risk: RiskLevel = "destructive"
    context: dict = Field(default_factory=dict)  # extra structured fields for display/audit

    def grant_key(self) -> Grant:
        return (self.kind, self.action)


class ApprovalDecision(BaseModel):
    approved: bool
    verdict: Verdict
    auto: bool = False  # True when no human was prompted
    reason: str = ""  # "risk=safe" | "auto_approve" | "session_grant:<action>" | "operator"


class ApprovalPolicy:
    """Pre-decision rules; returns None when the human must be asked."""

    def __init__(self, *, auto_approve: bool = False):
        self.auto_approve = auto_approve

    @classmethod
    def from_settings(cls, settings: Settings) -> "ApprovalPolicy":
        return cls(auto_approve=settings.auto_approve)

    def pre_decide(self, request: ApprovalRequest, grants: set[Grant]) -> ApprovalDecision | None:
        if request.kind == "tactical" and request.risk == "safe":
            return ApprovalDecision(approved=True, verdict="approve", auto=True, reason="risk=safe")
        if self.auto_approve:
            return ApprovalDecision(approved=True, verdict="approve", auto=True, reason="auto_approve")
        if request.grant_key() in grants:
            return ApprovalDecision(
                approved=True, verdict="approve", auto=True,
                reason=f"session_grant:{request.action}",
            )
        return None
