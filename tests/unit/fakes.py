"""Shared test doubles for the Phase 3 agent/tool/orchestrator suites."""

from __future__ import annotations

import httpx
from langchain_core.messages import AIMessage

from pentai.approval.manager import ApprovalManager
from pentai.approval.policy import ApprovalPolicy
from pentai.blackboard.board import Blackboard
from pentai.config import Settings
from pentai.scope.enforcer import ScopeEnforcer
from pentai.scope.model import ScopeDeclaration
from pentai.tools.context import ToolContext
from pentai.tools.throttle import Throttle


def fixed_resolver(mapping):
    """Deterministic DNS: hostname -> [ips]. Mirrors the scope-enforcer tests."""
    def resolve(host):
        if host in mapping:
            return mapping[host]
        raise OSError(f"no fake DNS entry for {host}")
    return resolve


def in_scope_enforcer(domains=("target.test",), cidrs=("172.30.0.0/16",), ports=(80, 443, 3000)):
    scope = ScopeDeclaration(domains=list(domains), cidrs=list(cidrs), ports=list(ports))
    resolver = fixed_resolver({
        "target.test": ["172.30.0.10"],
        "evil.test": ["8.8.8.8"],
    })
    return ScopeEnforcer(scope, resolver=resolver)


def no_throttle():
    """Throttle that never sleeps (rps=0 short-circuits)."""
    return Throttle(0)


class FakeChatModel:
    """Replays a scripted list of AIMessages; records bound tools."""

    def __init__(self, script):
        self._script = list(script)
        self.bound_tools = None
        self.invocations = []

    def bind_tools(self, tools):
        self.bound_tools = tools
        return self

    def invoke(self, messages):
        self.invocations.append(messages)
        if not self._script:
            return AIMessage(content="done")
        return self._script.pop(0)


def ai_tool_call(name, args, *, call_id="c1"):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def ai_text(text):
    return AIMessage(content=text)


class FakeExec:
    def __init__(self, stdout="", exit_code=0, stderr=""):
        self.stdout = stdout
        self.exit_code = exit_code
        self.stderr = stderr

    @property
    def ok(self):
        return self.exit_code == 0


class FakeSandbox:
    """Stand-in for SandboxManager.run_bash."""

    def __init__(self, stdout="", exit_code=0, stderr=""):
        self._result = FakeExec(stdout, exit_code, stderr)
        self.commands = []

    def run_bash(self, script, workdir=None):
        self.commands.append(script)
        return self._result

    def run_python(self, code, workdir=None):
        self.commands.append(code)
        return self._result


def mock_client(handler, *, follow_redirects=False):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=follow_redirects)


def make_context(tmp_path, *, http=None, sandbox=None, approval=None, agent="recon",
                 enforcer=None, settings=None):
    settings = settings or Settings(home=tmp_path / "home")
    blackboard = Blackboard(tmp_path / "session")
    return ToolContext(
        settings=settings,
        scope=enforcer or in_scope_enforcer(),
        blackboard=blackboard,
        throttle=no_throttle(),
        audit=None,
        approval=approval,
        sandbox=sandbox,
        http=http,
        agent=agent,
    )


def scripted_approval(*verdicts, auto_approve=False):
    answers = iter(verdicts)
    return ApprovalManager(
        ApprovalPolicy(auto_approve=auto_approve),
        prompter=lambda req: next(answers),
    )
