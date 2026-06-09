"""Tool dispatch gate (§2, §5, §9).

Every tool call from every agent flows through :meth:`ToolContext.dispatch`,
which applies — in order — tactical approval (destructive tools), the
app-layer scope check on the tool's declared target argument, and throttling
(inside the HTTP layer). Out-of-scope targets never execute: the model gets
the ``SCOPE VIOLATION`` text back as the tool result so it can adapt, and the
denial is already in the audit log.

Tool results are truncated to ``settings.tool_output_max_chars`` to protect
the context window (§12).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from pentai.approval.manager import ApprovalManager
from pentai.blackboard.board import Blackboard
from pentai.config import Settings
from pentai.scope.audit import AuditLog
from pentai.scope.enforcer import ScopeEnforcer, ScopeViolation
from pentai.tools.registry import ToolSpec
from pentai.tools.throttle import Throttle


@dataclass
class ToolContext:
    """Everything a tool needs, injected once per agent."""

    settings: Settings
    scope: ScopeEnforcer
    blackboard: Blackboard
    throttle: Throttle
    audit: AuditLog | None = None
    approval: ApprovalManager | None = None
    sandbox: object | None = None  # SandboxManager when a session container is up
    http: httpx.Client | None = None  # injectable transport for tests
    agent: str = ""
    extra: dict = field(default_factory=dict)

    def client(self) -> httpx.Client:
        if self.http is None:
            self.http = httpx.Client(timeout=15.0, follow_redirects=False)
        return self.http

    def dispatch(self, spec: ToolSpec, args: dict) -> str:
        """Gate and execute one tool call; always returns text for the model."""
        if self.approval is not None:
            detail = ", ".join(f"{k}={v!r}" for k, v in args.items())
            decision = self.approval.approve_tool(spec.name, agent=self.agent, detail=detail)
            if not decision.approved:
                return f"Tool '{spec.name}' skipped by operator."

        if spec.target_arg and spec.target_arg in args:
            target = str(args[spec.target_arg])
            decision = self.scope.check(target)
            if self.audit:
                self.audit.record_decision(decision, tool=spec.name, agent=self.agent)
            if not decision.allowed:
                return f"SCOPE VIOLATION: {target} — {decision.reason}. Do not retry this target."

        try:
            result = spec.func(self, **args)
        except ScopeViolation as exc:
            return f"{exc} Do not retry this target."
        except (httpx.HTTPError, TimeoutError, OSError) as exc:
            return f"Tool '{spec.name}' failed: {type(exc).__name__}: {exc}"
        return self._truncate(str(result))

    def _truncate(self, text: str) -> str:
        limit = self.settings.tool_output_max_chars
        if len(text) <= limit:
            return text
        return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"
