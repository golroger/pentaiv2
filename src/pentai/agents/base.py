"""Specialist agent runner (§9, §10).

A specialist is the same skill template every time: a persona (system prompt),
a least-privilege tool subset, and a persistence-first playbook. :class:`SpecialistAgent`
drives the tool-calling loop — bind the tools, let the model call them through
the scope/approval gate, feed results back — until the model stops calling
tools or the per-specialist turn budget is hit.

Per-agent scratch (the message list) is the *local* tier of the two-tier state
model (§8): a sliding window keeps it bounded on large targets. Findings are
never here — they live on the blackboard and are never summarized away.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from pentai.approval.manager import ApprovalAborted
from pentai.tools.context import ToolContext
from pentai.tools.registry import ToolSpec


@dataclass
class AgentResult:
    agent: str
    turns: int
    tool_calls: int
    aborted: bool = False
    final_text: str = ""


@dataclass
class SpecialistAgent:
    name: str
    persona: str  # system prompt: role + playbook (§10)
    tools: list[ToolSpec]
    max_turns: int = 12
    scratch_window: int = 30  # keep the system msg + last N scratch messages

    def __post_init__(self):
        self._by_name = {t.name: t for t in self.tools}

    def run(self, model, ctx: ToolContext, task: str) -> AgentResult:
        """Run the tool-calling loop against ``task`` until termination."""
        bound = model.bind_tools([t.to_openai() for t in self.tools])
        messages = [SystemMessage(self.persona), HumanMessage(task)]
        turns = tool_calls = 0

        while turns < self.max_turns:
            turns += 1
            ai: AIMessage = bound.invoke(self._trim(messages))
            messages.append(ai)

            calls = ai.tool_calls or []
            if not calls:
                return AgentResult(self.name, turns, tool_calls, final_text=_text(ai))

            for call in calls:
                tool_calls += 1
                spec = self._by_name.get(call["name"])
                if spec is None:
                    result = f"Unknown tool '{call['name']}'. Available: {', '.join(self._by_name)}."
                else:
                    try:
                        result = ctx.dispatch(spec, call.get("args", {}))
                    except ApprovalAborted:
                        messages.append(ToolMessage(content="Operator aborted the session.",
                                                    tool_call_id=call["id"]))
                        return AgentResult(self.name, turns, tool_calls, aborted=True)
                messages.append(ToolMessage(content=result, tool_call_id=call["id"]))

        return AgentResult(self.name, turns, tool_calls,
                           final_text="Stopped: per-specialist turn budget reached.")

    def _trim(self, messages: list) -> list:
        """Sliding window over scratch; the system prompt is always kept.

        Never severs a ToolMessage from its AIMessage tool call — providers
        reject an orphaned tool result — so the window start is nudged back to
        the most recent AIMessage that opens a clean turn boundary.
        """
        if len(messages) <= self.scratch_window + 1:
            return messages
        head, tail = messages[0], messages[1:]
        window = tail[-self.scratch_window:]
        while window and isinstance(window[0], ToolMessage):
            window = window[1:]
        return [head, *window]


def _text(message: AIMessage) -> str:
    if isinstance(message.content, str):
        return message.content
    parts = [p.get("text", "") if isinstance(p, dict) else str(p) for p in message.content]
    return "".join(parts)
