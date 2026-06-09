"""Approval manager (§2) — human-in-the-loop gate with full audit.

Every strategic dispatch and every destructive tactical action flows through
:meth:`ApprovalManager.request`. The prompter is an injected callable
(``ApprovalRequest -> Verdict``), same idiom as ``Attestation``'s ``input_fn``:
tests script it, the CLI passes :class:`~pentai.approval.prompt.RichPrompter`,
and Phase 3 passes a prompter that wraps LangGraph ``interrupt()``.

interrupt() compatibility invariant: ``request()`` performs **no side effects
(grants, audit writes) before the prompter returns**. On resume LangGraph
re-runs the node from the top and ``interrupt()`` replays the stored answer,
so everything up to the prompter call must be re-entrant. Do not move audit
or grant recording above the prompt.
"""

from __future__ import annotations

from typing import Callable

from pentai.approval.policy import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequest,
    Grant,
    Verdict,
)
from pentai.approval.risk import risk_of
from pentai.scope.audit import AuditLog

Prompter = Callable[[ApprovalRequest], Verdict]


class ApprovalAborted(Exception):
    """Operator chose 'quit' at an approval prompt. Carries the request."""

    def __init__(self, request: ApprovalRequest):
        super().__init__(f"operator aborted at approval of {request.kind} action '{request.action}'")
        self.request = request


class ApprovalManager:
    """Session-scoped approval gate: policy + per-action grants + audit."""

    def __init__(self, policy: ApprovalPolicy, *, prompter: Prompter, audit: AuditLog | None = None):
        self._policy = policy
        self._prompter = prompter
        self._audit = audit
        self._grants: set[Grant] = set()

    def request(self, req: ApprovalRequest) -> ApprovalDecision:
        """Decide ``req``: auto-approve per policy or ask the human.

        ``skip`` returns ``approved=False`` (the caller records it and moves
        on); ``quit`` raises :class:`ApprovalAborted` after auditing, because
        continuing the session is never sensible.
        """
        decision = self._policy.pre_decide(req, self._grants)
        if decision is None:
            verdict = self._prompter(req)
            if verdict == "approve_all":
                self._grants.add(req.grant_key())
            decision = ApprovalDecision(
                approved=verdict in ("approve", "approve_all"),
                verdict=verdict,
                reason="operator",
            )
        self._record(req, decision)
        if decision.verdict == "quit":
            raise ApprovalAborted(req)
        return decision

    # ---- convenience wrappers for Phase 3 call sites ----
    def approve_tool(self, tool: str, *, agent: str = "", detail: str = "", **context) -> ApprovalDecision:
        """Tactical approval for one tool invocation; risk looked up fail-closed."""
        return self.request(ApprovalRequest(
            kind="tactical", action=tool, agent=agent, detail=detail,
            risk=risk_of(tool), context=context,
        ))

    def approve_dispatch(self, specialist: str, *, rationale: str = "", agent: str = "orchestrator") -> ApprovalDecision:
        """Strategic approval for the orchestrator dispatching a specialist."""
        return self.request(ApprovalRequest(
            kind="strategic", action=specialist, agent=agent, detail=rationale,
        ))

    def _record(self, req: ApprovalRequest, decision: ApprovalDecision) -> None:
        if self._audit:
            self._audit.record_event(
                "approval",
                approval_kind=req.kind,
                action=req.action,
                agent=req.agent,
                risk=req.risk,
                detail=req.detail,
                verdict=decision.verdict,
                approved=decision.approved,
                auto=decision.auto,
                reason=decision.reason,
            )
