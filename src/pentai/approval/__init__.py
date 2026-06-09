"""Approval subsystem (§2) — human-in-the-loop on destructive actions.

Strategic approval gates the orchestrator dispatching a specialist; tactical
approval gates genuinely destructive tools (code execution, brute force,
installs). Verdicts: approve / skip / approve-all-for-session / quit, with an
explicit yolo opt-in (``PENTAI_AUTO_APPROVE``). Every decision — including
auto-approvals — lands in the audit log.
"""

from pentai.approval.manager import ApprovalAborted, ApprovalManager, Prompter
from pentai.approval.policy import (
    ApprovalDecision,
    ApprovalKind,
    ApprovalPolicy,
    ApprovalRequest,
    Verdict,
)
from pentai.approval.prompt import RichPrompter
from pentai.approval.risk import TOOL_RISK, RiskLevel, risk_of

__all__ = [
    "ApprovalManager",
    "ApprovalAborted",
    "ApprovalPolicy",
    "ApprovalRequest",
    "ApprovalDecision",
    "ApprovalKind",
    "Verdict",
    "Prompter",
    "RichPrompter",
    "RiskLevel",
    "TOOL_RISK",
    "risk_of",
]
