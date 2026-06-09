"""Tool specifications (§9).

A :class:`ToolSpec` is the declarative unit of least-privilege partitioning:
each agent is constructed with an explicit list of specs — its entire tool
surface. Specs carry the JSON-schema parameters handed to the LLM and the
name of the argument that designates the network target, which the dispatch
gate scope-checks before the tool runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict  # JSON schema for the LLM ({"type": "object", "properties": ...})
    func: Callable  # func(ctx: ToolContext, **kwargs) -> str
    target_arg: str = ""  # argument holding the URL/host to scope-check pre-flight

    def to_openai(self) -> dict:
        """OpenAI-format function definition (what ``bind_tools`` consumes)."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


def _params(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": properties, "required": required}


def spec(
    name: str,
    description: str,
    properties: dict,
    required: list[str],
    func: Callable,
    *,
    target_arg: str = "",
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=description,
        parameters=_params(properties, required),
        func=func,
        target_arg=target_arg,
    )
