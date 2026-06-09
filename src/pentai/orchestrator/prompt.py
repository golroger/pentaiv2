"""LangGraph interrupt() prompter (§2).

Bridges the approval layer to LangGraph's human-in-the-loop: when a decision
needs the operator, the graph pauses via ``interrupt()`` and the REPL renders
the request, then resumes with ``Command(resume={"verdict": ...})``.

This is the *only* Phase-3 glue the approval layer needs — the manager was
built prompter-agnostic. The interrupt() re-entrancy invariant
(``ApprovalManager`` docstring) holds because the manager performs no side
effects before the prompter returns.
"""

from __future__ import annotations

from langgraph.errors import GraphInterrupt
from langgraph.types import interrupt

from pentai.approval.policy import ApprovalRequest, Verdict


def interrupt_prompter(request: ApprovalRequest) -> Verdict:
    """Pause the graph for an operator verdict on ``request``."""
    payload = interrupt(request.model_dump())
    if isinstance(payload, dict):
        return payload.get("verdict", "skip")
    return payload  # a bare verdict string is accepted too


__all__ = ["interrupt_prompter", "GraphInterrupt"]
