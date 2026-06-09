import json
from io import StringIO

import pytest
from rich.console import Console

from pentai.approval import (
    ApprovalAborted,
    ApprovalManager,
    ApprovalPolicy,
    ApprovalRequest,
    RichPrompter,
    risk_of,
)
from pentai.scope.audit import AuditLog


def _never_prompt(request):
    raise AssertionError(f"prompter should not be called for {request.action}")


def _scripted(*verdicts):
    answers = iter(verdicts)
    return lambda request: next(answers)


def _manager(prompter, *, auto_approve=False, audit=None) -> ApprovalManager:
    return ApprovalManager(ApprovalPolicy(auto_approve=auto_approve), prompter=prompter, audit=audit)


# ---- risk registry ----

def test_risk_of_known_tools():
    assert risk_of("run_bash") == "destructive"
    assert risk_of("brute_force_login") == "destructive"
    assert risk_of("http_request") == "safe"
    assert risk_of("record_finding") == "safe"


def test_risk_of_unknown_tool_fails_closed():
    assert risk_of("totally_new_tool") == "destructive"


# ---- auto decisions (prompter never called) ----

def test_safe_tactical_auto_approved():
    decision = _manager(_never_prompt).approve_tool("http_request", agent="recon")
    assert decision.approved and decision.auto and decision.reason == "risk=safe"


def test_yolo_auto_approves_destructive():
    decision = _manager(_never_prompt, auto_approve=True).approve_tool("run_bash", agent="injection")
    assert decision.approved and decision.auto and decision.reason == "auto_approve"


def test_strategic_dispatch_prompts_even_when_action_is_cheap():
    manager = _manager(_scripted("approve"))
    decision = manager.approve_dispatch("recon", rationale="new target")
    assert decision.approved and not decision.auto and decision.reason == "operator"


# ---- operator verdicts ----

def test_skip_returns_unapproved_without_raising():
    decision = _manager(_scripted("skip")).approve_tool("run_bash")
    assert decision.approved is False and decision.verdict == "skip"


def test_quit_raises_approval_aborted():
    manager = _manager(_scripted("quit"))
    with pytest.raises(ApprovalAborted) as exc:
        manager.approve_tool("run_bash", agent="injection")
    assert exc.value.request.action == "run_bash"


# ---- approve-all session grants (per-action) ----

def test_approve_all_grants_only_that_action():
    manager = _manager(_scripted("approve_all", "skip"))
    first = manager.approve_tool("run_bash")
    assert first.approved and first.verdict == "approve_all"

    again = manager.approve_tool("run_bash")  # covered by the grant, no prompt
    assert again.approved and again.auto and again.reason == "session_grant:run_bash"

    other = manager.approve_tool("run_python")  # different action still prompts
    assert other.verdict == "skip"


def test_strategic_grant_does_not_cover_tactical():
    manager = _manager(_scripted("approve_all", "skip"))
    manager.approve_dispatch("run_bash")  # strategic grant on the same name
    decision = manager.approve_tool("run_bash")
    assert decision.verdict == "skip"  # tactical still prompted


# ---- audit integration ----

def test_every_request_is_audited(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", session_id="s1")
    manager = _manager(_scripted("approve", "quit"), audit=audit)
    manager.approve_tool("http_request")  # auto (safe)
    manager.approve_tool("run_bash", agent="injection", detail="nmap sweep")
    with pytest.raises(ApprovalAborted):
        manager.approve_tool("install_package")

    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [e["kind"] for e in events] == ["approval"] * 3
    assert events[0]["auto"] is True and events[0]["reason"] == "risk=safe"
    assert events[1]["action"] == "run_bash" and events[1]["approved"] is True
    assert events[1]["detail"] == "nmap sweep"
    assert events[2]["verdict"] == "quit" and events[2]["approved"] is False


# ---- Rich prompter ----

def _prompter_with(*answers) -> RichPrompter:
    script = iter(answers)
    console = Console(file=StringIO(), force_terminal=False)
    return RichPrompter(console=console, input_fn=lambda _: next(script))


def _request() -> ApprovalRequest:
    return ApprovalRequest(kind="tactical", action="run_bash", agent="injection",
                           detail="sqlmap -u ...", context={"target": "http://x"})


def test_rich_prompter_maps_letters_and_words():
    assert _prompter_with("a")(_request()) == "approve"
    assert _prompter_with("approve")(_request()) == "approve"
    assert _prompter_with("s")(_request()) == "skip"
    assert _prompter_with("A")(_request()) == "approve_all"
    assert _prompter_with("all")(_request()) == "approve_all"
    assert _prompter_with("q")(_request()) == "quit"


def test_rich_prompter_reprompts_on_garbage():
    prompter = _prompter_with("???", "", "yes please", "a")
    assert prompter(_request()) == "approve"
