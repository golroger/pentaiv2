"""Session assembly (§3) — wire the security core, tools, and graph together.

:func:`build_session` constructs everything an engagement needs from a scope +
settings: the scope enforcer, blackboard, throttle, approval manager, the
specialist roster, and the per-agent ToolContext factory the orchestrator uses
to give each specialist its own scoped, gated tool surface. It deliberately
does NOT start the sandbox or instantiate an LLM — those have external
dependencies (Docker, API keys) the caller (the Phase-7 CLI/REPL) owns and the
unit tests substitute.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pentai.agents import SPECIALIST_FACTORIES
from pentai.agents.base import SpecialistAgent
from pentai.approval.manager import ApprovalManager
from pentai.approval.policy import ApprovalPolicy
from pentai.blackboard.board import Blackboard
from pentai.config import Settings
from pentai.orchestrator.budget import Budget
from pentai.orchestrator.graph import OrchestratorDeps, build_orchestrator
from pentai.scope.attestation import AttestationRecord
from pentai.scope.audit import AuditLog
from pentai.scope.enforcer import Resolver, ScopeEnforcer
from pentai.scope.model import ScopeDeclaration
from pentai.tools.context import ToolContext
from pentai.tools.throttle import Throttle


@dataclass
class Session:
    settings: Settings
    session_id: str
    target: str
    enforcer: ScopeEnforcer
    blackboard: Blackboard
    throttle: Throttle
    approval: ApprovalManager
    audit: AuditLog
    agents: dict[str, SpecialistAgent]
    deps: OrchestratorDeps
    sandbox: object | None = None

    def make_context(self, agent: str) -> ToolContext:
        return ToolContext(
            settings=self.settings,
            scope=self.enforcer,
            blackboard=self.blackboard,
            throttle=self.throttle,
            audit=self.audit,
            approval=self.approval,
            sandbox=self.sandbox,
            agent=agent,
        )


def build_session(
    settings: Settings,
    scope: ScopeDeclaration,
    session_id: str,
    target: str,
    *,
    model,
    prompter,
    resolver: Resolver | None = None,
    sandbox: object | None = None,
    clock=None,
    agent_names: list[str] | None = None,
) -> Session:
    """Assemble a ready-to-run session. ``model`` and ``prompter`` are injected."""
    session_dir = settings.sessions_dir / session_id
    fingerprint = AttestationRecord.fingerprint(scope)

    enforcer = ScopeEnforcer(scope, resolver=resolver)
    audit = AuditLog(settings.audit_dir / f"{session_id}.jsonl",
                     scope_fingerprint=fingerprint, session_id=session_id)
    blackboard = Blackboard(session_dir, session_id=session_id, target=target,
                            scope_fingerprint=fingerprint, audit=audit)
    throttle = Throttle(settings.throttle_rps, settings.throttle_jitter)
    approval = ApprovalManager(ApprovalPolicy.from_settings(settings),
                               prompter=prompter, audit=audit)

    names = agent_names or list(SPECIALIST_FACTORIES)
    agents = {name: SPECIALIST_FACTORIES[name]() for name in names}

    budget_kwargs = {"clock": clock} if clock else {}
    budget = Budget.from_settings(settings, **budget_kwargs)

    session = Session(
        settings=settings, session_id=session_id, target=target,
        enforcer=enforcer, blackboard=blackboard, throttle=throttle,
        approval=approval, audit=audit, agents=agents, sandbox=sandbox,
        deps=None,  # set below once make_context is bound
    )
    session.deps = OrchestratorDeps(
        blackboard=blackboard, approval=approval, budget=budget, model=model,
        agents=agents, make_context=session.make_context, audit=audit,
    )
    return session


def run_session(session: Session, *, checkpointer=None, config: dict | None = None) -> dict:
    """Compile and run the orchestrator graph to termination; returns final state."""
    graph = build_orchestrator(session.deps, checkpointer=checkpointer)
    initial = {"target": session.target, "dispatched": [], "log": []}
    run_config = config or ({"configurable": {"thread_id": session.session_id}} if checkpointer else {})
    return graph.invoke(initial, config=run_config)
