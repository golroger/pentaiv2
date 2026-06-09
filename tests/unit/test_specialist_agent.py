from fakes import (
    FakeChatModel,
    ai_text,
    ai_tool_call,
    make_context,
    scripted_approval,
)
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage

from pentai.agents.base import SpecialistAgent
from pentai.tools.registry import spec


def _probe_spec(recorder):
    def run(ctx, **kw):
        recorder.append(kw)
        return "tool result"
    return spec("probe", "probe a url", {"url": {"type": "string"}}, ["url"], run, target_arg="url")


def _agent(tools, **kw):
    return SpecialistAgent(name="recon", persona="map the target", tools=tools, **kw)


def test_agent_runs_tool_then_stops_on_text(tmp_path):
    calls = []
    agent = _agent([_probe_spec(calls)])
    model = FakeChatModel([
        ai_tool_call("probe", {"url": "http://target.test/"}),
        ai_text("surface mapped"),
    ])
    ctx = make_context(tmp_path)
    result = agent.run(model, ctx, "Target: http://target.test/")
    assert result.tool_calls == 1
    assert result.final_text == "surface mapped"
    assert calls == [{"url": "http://target.test/"}]


def test_agent_binds_only_its_tools(tmp_path):
    agent = _agent([_probe_spec([])])
    model = FakeChatModel([ai_text("done")])
    agent.run(model, make_context(tmp_path), "go")
    assert [t["function"]["name"] for t in model.bound_tools] == ["probe"]


def test_agent_stops_at_turn_budget(tmp_path):
    calls = []
    agent = _agent([_probe_spec(calls)], max_turns=3)
    # always asks for another tool call → never volunteers a text answer
    model = FakeChatModel([ai_tool_call("probe", {"url": "http://target.test/"}) for _ in range(10)])
    result = agent.run(model, make_context(tmp_path), "go")
    assert result.turns == 3
    assert "turn budget" in result.final_text


def test_agent_aborts_on_operator_quit(tmp_path):
    calls = []
    agent = _agent([
        spec("run_bash", "x", {"script": {"type": "string"}}, ["script"],
             lambda ctx, **kw: "ran")
    ])
    model = FakeChatModel([ai_tool_call("run_bash", {"script": "id"})])
    ctx = make_context(tmp_path, approval=scripted_approval("quit"))
    result = agent.run(model, ctx, "go")
    assert result.aborted is True


def test_trim_keeps_system_and_avoids_orphan_tool_message():
    agent = _agent([_probe_spec([])], scratch_window=2)
    messages = [
        SystemMessage("persona"),
        AIMessage(content="", tool_calls=[{"name": "probe", "args": {}, "id": "x"}]),
        ToolMessage(content="r", tool_call_id="x"),
        AIMessage(content="next"),
    ]
    trimmed = agent._trim(messages)
    assert isinstance(trimmed[0], SystemMessage)
    # window of 2 would start on the orphan ToolMessage; it must be dropped
    assert not isinstance(trimmed[1], ToolMessage)
