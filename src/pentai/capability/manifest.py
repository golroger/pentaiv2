"""Capability manifest (§7).

A cross-session, declarative record of learned tools (apt packages, pip libs,
NSE scripts). Each fresh session container provisions from it. Entries are
**provenance-tagged** (which target/session they came from) and carry an
``approved`` flag — persistence into the store is operator-gated (full gating in
``promotion.py``), so a poisoned install cannot silently outlive an engagement.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

PackageKind = Literal["apt", "pip", "nse"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ManifestEntry(BaseModel):
    kind: PackageKind
    name: str
    approved: bool = False
    # Provenance: where this capability was learned.
    source_session: str = ""
    source_target: str = ""
    added_at: str = Field(default_factory=_now)
    note: str = ""

    def key(self) -> tuple[str, str]:
        return (self.kind, self.name)


class CapabilityManifest(BaseModel):
    """The persisted set of learned tools."""

    entries: list[ManifestEntry] = Field(default_factory=list)

    # ---- query ----
    def has(self, kind: PackageKind, name: str) -> bool:
        return any(e.kind == kind and e.name == name for e in self.entries)

    def approved_entries(self) -> list[ManifestEntry]:
        return [e for e in self.entries if e.approved]

    def pending_entries(self) -> list[ManifestEntry]:
        return [e for e in self.entries if not e.approved]

    # ---- mutate ----
    def upsert(self, entry: ManifestEntry) -> None:
        for i, existing in enumerate(self.entries):
            if existing.key() == entry.key():
                self.entries[i] = entry
                return
        self.entries.append(entry)

    def remove(self, kind: PackageKind, name: str) -> bool:
        before = len(self.entries)
        self.entries = [e for e in self.entries if not (e.kind == kind and e.name == name)]
        return len(self.entries) != before

    # ---- persistence ----
    @classmethod
    def load(cls, path: str | Path) -> "CapabilityManifest":
        p = Path(path)
        if not p.exists():
            return cls()
        return cls.model_validate_json(p.read_text(encoding="utf-8"))

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.model_dump_json(indent=2), encoding="utf-8")
