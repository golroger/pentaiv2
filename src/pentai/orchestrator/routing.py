"""Surface routing helpers (§11).

Reads the blackboard surface map and turns it into the work items a web
specialist consumes: *injectable targets* — forms (every input is a candidate
parameter) and parameterized URLs (every query key is a candidate). The
orchestrator uses :func:`injectable_targets` both to decide whether to dispatch
the injection specialist and to build the concrete task it hands over.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from pentai.blackboard.board import Blackboard


def injectable_targets(blackboard: Blackboard) -> list[dict]:
    """Forms and parameterized URLs worth injection testing."""
    state = blackboard.state
    targets: list[dict] = []

    for form in state.forms:
        names = [i.name for i in form.inputs]
        if names:
            targets.append({
                "kind": "form",
                "url": form.action,
                "method": form.method,
                "params": names,
                "page_url": form.page_url,
            })

    for url_entry in state.urls:
        params = [k for k, _ in parse_qsl(urlsplit(url_entry.url).query)]
        if params:
            targets.append({
                "kind": "url",
                "url": url_entry.url,
                "method": "GET",
                "params": sorted(set(params)),
            })

    return targets


def has_injectable_surface(blackboard: Blackboard) -> bool:
    return bool(injectable_targets(blackboard))


def describe_targets(targets: list[dict]) -> str:
    """Compact human/LLM-readable list for a specialist's task prompt."""
    if not targets:
        return "(no injectable targets)"
    lines = []
    for t in targets:
        params = ", ".join(t["params"])
        lines.append(f"- {t['kind']} {t['method']} {t['url']} — params: {params}")
    return "\n".join(lines)
