"""Blackboard subsystem (§8) — shared per-session knowledge store.

Two-tier state model: this blackboard holds the *global* session knowledge
(target, attack-surface map, findings) that every agent reads and writes;
per-agent scratch lives in each specialist's own LangGraph subgraph state
(Phase 3) and may be summarized — findings here never are.
"""

from pentai.blackboard.board import Blackboard, SurfaceKind
from pentai.blackboard.schema import (
    BlackboardState,
    EntryStatus,
    Finding,
    FormEntry,
    FormInput,
    ServiceEntry,
    Severity,
    TechnologyEntry,
    UrlEntry,
    merge_findings,
    url_signature,
)

__all__ = [
    "Blackboard",
    "BlackboardState",
    "SurfaceKind",
    "EntryStatus",
    "UrlEntry",
    "FormEntry",
    "FormInput",
    "TechnologyEntry",
    "ServiceEntry",
    "Finding",
    "Severity",
    "merge_findings",
    "url_signature",
]
