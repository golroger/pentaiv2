"""Orchestrator graph (§3, §11) — orchestrator-workers over the blackboard.

LangGraph ``StateGraph`` with three nodes wired into the pentest cycle:

    plan ──> dispatch ──> plan ...      (loop while work remains and budget holds)
      │
      └──> END             (surface exhausted or budget hit)

The orchestrator never talks to specialists point-to-point: it reads the
blackboard surface map, decides the next specialist (strategic approval gates
the dispatch), the specialist posts discoveries back, and the loop re-plans.
In Phase 3 the only specialist is recon — a new target dispatches recon first
and nothing else runs (the §11 rule). Web/network fan-out is added in Phase 4
by extending :func:`plan`'s routing, not by reshaping the graph.

The blackboard, approval manager, agents, and per-specialist ToolContext
factory live in :class:`OrchestratorDeps`, passed via the graph config rather
than the checkpointed state (they are live objects, not serializable state).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Callable, TypedDict

from langgraph.graph import END, START, StateGraph

from pentai.agents.base import SpecialistAgent
from pentai.approval.manager import ApprovalAborted, ApprovalManager
from pentai.blackboard.board import Blackboard
from pentai.orchestrator.budget import Budget
from pentai.orchestrator.routing import (
    describe_targets,
    has_injectable_surface,
    injectable_targets,
)
from pentai.tools.context import ToolContext


@dataclass
class OrchestratorDeps:
    """Live collaborators handed to graph nodes (not part of checkpointed state)."""

    blackboard: Blackboard
    approval: ApprovalManager
    budget: Budget
    model: object  # specialist chat model
    agents: dict[str, SpecialistAgent]
    make_context: Callable[[str], ToolContext]  # agent name -> ToolContext
    audit: object | None = None


def _add_log(left: list, right: list) -> list:
    return left + right


class OrchestratorState(TypedDict, total=False):
    target: str
    next_specialist: str  # chosen by plan(); "" means stop
    # Additive across dispatches: each dispatch appends its specialist, so the
    # recon-once / specialist-once guards in plan() see the full history.
    dispatched: Annotated[list, _add_log]
    log: Annotated[list, _add_log]
    stop_reason: str
    aborted: bool


def plan(state: OrchestratorState, deps: OrchestratorDeps) -> dict:
    """Routing (§11): pick the next specialist from the blackboard, or stop."""
    if deps.budget.exceeded():
        return {"next_specialist": "", "stop_reason": deps.budget.reason()}

    dispatched = state.get("dispatched", [])

    # New target → recon first; nothing else runs until a surface map exists.
    if "recon" not in dispatched:
        return {"next_specialist": "recon", "log": ["plan: dispatch recon (new target)"]}

    # Surface mapped → fan out web specialists over the injectable surface.
    # Phase 4 ships one web specialist (injection); the client-side, auth, and
    # network specialists slot in here in Phase 5 with their own surface checks.
    if "injection" in deps.agents and "injection" not in dispatched \
            and has_injectable_surface(deps.blackboard):
        n = len(injectable_targets(deps.blackboard))
        return {"next_specialist": "injection",
                "log": [f"plan: dispatch injection over {n} injectable target(s)"]}

    has_surface = any(deps.blackboard.summary()["counts"][k] for k in ("urls", "forms", "services"))
    reason = "surface exhausted" if has_surface else "recon found no surface"
    return {"next_specialist": "", "stop_reason": reason}


def dispatch(state: OrchestratorState, deps: OrchestratorDeps) -> dict:
    """Strategic-approve and run the chosen specialist; its findings hit the board."""
    name = state["next_specialist"]
    agent = deps.agents[name]
    deps.budget.tick()

    try:
        decision = deps.approval.approve_dispatch(
            name, rationale=f"dispatch {name} against {state['target']}"
        )
    except ApprovalAborted:
        return {"aborted": True, "next_specialist": "", "stop_reason": "operator aborted",
                "dispatched": [name], "log": [f"dispatch: {name} aborted by operator"]}
    if not decision.approved:
        return {"dispatched": [name], "log": [f"dispatch: {name} skipped by operator"]}

    ctx = deps.make_context(name)
    task = _task_for(name, state["target"], deps.blackboard)
    result = agent.run(deps.model, ctx, task)
    return {
        "dispatched": [name],
        "aborted": result.aborted,
        "log": [f"dispatch: {name} ran {result.turns} turns, {result.tool_calls} tool calls"],
    }


def _task_for(name: str, target: str, blackboard: Blackboard) -> str:
    """Build the specialist's task prompt from the live blackboard."""
    if name == "injection":
        targets = injectable_targets(blackboard)
        return (
            f"Target: {target}\n"
            f"Test these injectable targets for SQL injection and record what you confirm:\n"
            f"{describe_targets(targets)}"
        )
    return f"Target: {target}\nBlackboard so far: {blackboard.summary()}"


def _route_after_plan(state: OrchestratorState) -> str:
    return "dispatch" if state.get("next_specialist") else END


def _route_after_dispatch(state: OrchestratorState) -> str:
    return END if state.get("aborted") else "plan"


def build_orchestrator(deps: OrchestratorDeps, *, checkpointer=None):
    """Compile the orchestrator graph. ``deps`` is bound into every node."""
    graph = StateGraph(OrchestratorState)
    graph.add_node("plan", lambda s: plan(s, deps))
    graph.add_node("dispatch", lambda s: dispatch(s, deps))
    graph.add_edge(START, "plan")
    graph.add_conditional_edges("plan", _route_after_plan, {"dispatch": "dispatch", END: END})
    graph.add_conditional_edges("dispatch", _route_after_dispatch, {"plan": "plan", END: END})
    return graph.compile(checkpointer=checkpointer)
