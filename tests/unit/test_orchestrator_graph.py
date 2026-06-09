from dataclasses import dataclass, field

from fakes import in_scope_enforcer, no_throttle, scripted_approval
from pentai.agents.base import AgentResult
from pentai.blackboard.board import Blackboard
from pentai.blackboard.schema import Finding, FormEntry, FormInput, UrlEntry
from pentai.config import Settings
from pentai.orchestrator.budget import Budget
from pentai.orchestrator.graph import OrchestratorDeps, build_orchestrator
from pentai.tools.context import ToolContext


@dataclass
class FakeAgent:
    name: str
    posts_surface: bool = True
    aborted: bool = False

    def run(self, model, ctx, task) -> AgentResult:
        if self.posts_surface:
            ctx.blackboard.post(UrlEntry(url="http://target.test/found", discovered_by=self.name))
        return AgentResult(self.name, turns=2, tool_calls=3, aborted=self.aborted)


@dataclass
class ReconPostingForm:
    """Recon stand-in that maps an injectable form onto the blackboard."""

    name: str = "recon"

    def run(self, model, ctx, task) -> AgentResult:
        ctx.blackboard.post(FormEntry(
            action="http://target.test/login", method="POST",
            inputs=[FormInput(name="user"), FormInput(name="pass")],
            discovered_by="recon",
        ))
        return AgentResult("recon", turns=1, tool_calls=1)


@dataclass
class RecordingInjection:
    """Injection stand-in that records a finding and remembers its task."""

    name: str = "injection"
    tasks: list = field(default_factory=list)

    def run(self, model, ctx, task) -> AgentResult:
        self.tasks.append(task)
        ctx.blackboard.record_finding(Finding(
            title="SQLi in user", vuln_class="sqli", severity="high",
            affected_url="http://target.test/login", parameter="user",
            confirmed=True, agent="injection",
        ))
        return AgentResult("injection", turns=4, tool_calls=6)


def _deps(tmp_path, *, approval, agent, budget=None, agents=None):
    blackboard = Blackboard(tmp_path / "session", target="http://target.test/")

    def make_context(name):
        return ToolContext(
            settings=Settings(home=tmp_path / "home"),
            scope=in_scope_enforcer(),
            blackboard=blackboard,
            throttle=no_throttle(),
            agent=name,
        )

    return OrchestratorDeps(
        blackboard=blackboard,
        approval=approval,
        budget=budget or Budget(max_turns=50, max_wall_seconds=3600),
        model=object(),
        agents=agents or {"recon": agent},
        make_context=make_context,
    )


def _run(deps):
    graph = build_orchestrator(deps)
    return graph.invoke({"target": "http://target.test/", "dispatched": [], "log": []})


def test_recon_runs_first_then_surface_exhausted(tmp_path):
    deps = _deps(tmp_path, approval=scripted_approval("approve"), agent=FakeAgent("recon"))
    state = _run(deps)
    assert state["dispatched"] == ["recon"]
    assert state["stop_reason"] == "surface exhausted"
    assert deps.blackboard.state.urls  # recon posted surface
    assert any("dispatch: recon ran" in line for line in state["log"])


def test_budget_exceeded_stops_before_dispatch(tmp_path):
    spent = Budget(max_turns=0, max_wall_seconds=3600)  # already over
    deps = _deps(tmp_path, approval=scripted_approval("approve"),
                 agent=FakeAgent("recon"), budget=spent)
    state = _run(deps)
    assert state["dispatched"] == []
    assert "turn budget" in state["stop_reason"]


def test_strategic_skip_does_not_run_specialist(tmp_path):
    agent = FakeAgent("recon")
    deps = _deps(tmp_path, approval=scripted_approval("skip"), agent=agent)
    state = _run(deps)
    assert state["dispatched"] == ["recon"]
    assert deps.blackboard.state.urls == []  # specialist never ran
    assert state["stop_reason"] == "recon found no surface"


def test_operator_quit_aborts_run(tmp_path):
    deps = _deps(tmp_path, approval=scripted_approval("quit"), agent=FakeAgent("recon"))
    state = _run(deps)
    assert state.get("aborted") is True
    assert state["stop_reason"] == "operator aborted"


def test_recon_then_injection_fanout(tmp_path):
    injection = RecordingInjection()
    deps = _deps(
        tmp_path,
        approval=scripted_approval("approve", "approve"),  # strategic approve x2
        agent=None,
        agents={"recon": ReconPostingForm(), "injection": injection},
    )
    state = _run(deps)
    assert state["dispatched"] == ["recon", "injection"]
    assert state["stop_reason"] == "surface exhausted"
    # injection received a concrete task naming the injectable form + params
    assert "http://target.test/login" in injection.tasks[0]
    assert "user" in injection.tasks[0] and "pass" in injection.tasks[0]
    # the finding landed on the blackboard
    findings = deps.blackboard.state.findings
    assert len(findings) == 1 and findings[0].vuln_class == "sqli"


def test_injection_skipped_when_no_injectable_surface(tmp_path):
    # recon posts only a plain URL (no params, no forms) → injection not dispatched
    deps = _deps(
        tmp_path,
        approval=scripted_approval("approve"),
        agent=None,
        agents={"recon": FakeAgent("recon"), "injection": RecordingInjection()},
    )
    state = _run(deps)
    assert state["dispatched"] == ["recon"]
    assert state["stop_reason"] == "surface exhausted"
