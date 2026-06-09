"""Blackboard service (§8) — the shared per-session knowledge store.

Agents do not message point-to-point: specialists ``post()`` discoveries and
``record_finding()`` confirmed vulnerabilities; the orchestrator reads
``pending()`` / ``summary()`` to decide what to dispatch next, and ``claim()``
hands a surface entry to exactly one specialist (atomic under the lock, so a
parallel fan-out cannot double-test an endpoint).

The blackboard is **not** LangGraph graph state. Graph state carries messages
and per-agent scratch (summarizable); the blackboard is an external store
handed to nodes/tools. SQLite checkpointing (Phase 3) restores the graph;
``blackboard.json`` restores knowledge — two independent resume paths, so a
resumed session keeps its surface map and findings without re-running recon.

Every mutation persists immediately via atomic replace: the JSON stays small,
writes are sub-millisecond, and a crashed session loses nothing.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Literal

from pentai.blackboard.schema import (
    BlackboardState,
    Finding,
    FormEntry,
    ServiceEntry,
    SurfaceBase,
    TechnologyEntry,
    UrlEntry,
    _now,
    merge_findings,
)
from pentai.scope.audit import AuditLog

SurfaceKind = Literal["urls", "forms", "technologies", "services"]

_KIND_BY_TYPE: dict[type, SurfaceKind] = {
    UrlEntry: "urls",
    FormEntry: "forms",
    TechnologyEntry: "technologies",
    ServiceEntry: "services",
}


class Blackboard:
    """Per-session shared knowledge store, persisted to ``<session_dir>/blackboard.json``."""

    FILENAME = "blackboard.json"

    def __init__(
        self,
        session_dir: str | Path,
        *,
        session_id: str = "",
        target: str = "",
        scope_fingerprint: str = "",
        audit: AuditLog | None = None,
    ):
        self.path = Path(session_dir) / self.FILENAME
        self._lock = threading.Lock()
        self._audit = audit
        self.state = BlackboardState.load(self.path)
        if not self.state.session_id:
            self.state.session_id = session_id
        if not self.state.target:
            self.state.target = target
        if not self.state.scope_fingerprint:
            self.state.scope_fingerprint = scope_fingerprint

    # ---- surface map ----
    def post(self, entry: SurfaceBase) -> bool:
        """Upsert a surface entry; returns True if it was new.

        Re-posting an existing entry refreshes its observation fields but never
        resets lifecycle/provenance (a re-crawl must not un-claim work).
        """
        kind = _KIND_BY_TYPE[type(entry)]
        with self._lock:
            entries = getattr(self.state, kind)
            was_new = True
            for i, existing in enumerate(entries):
                if existing.key() == entry.key():
                    entries[i] = entry.model_copy(
                        update={
                            "status": existing.status,
                            "claimed_by": existing.claimed_by,
                            "claimed_at": existing.claimed_at,
                            "discovered_by": existing.discovered_by,
                            "discovered_at": existing.discovered_at,
                        }
                    )
                    was_new = False
                    break
            else:
                entries.append(entry)
            self._save()
        if self._audit:
            self._audit.record_event(
                "blackboard_post",
                surface=kind,
                key=list(entry.key()),
                agent=entry.discovered_by,
                new=was_new,
            )
        return was_new

    def pending(self, kind: SurfaceKind) -> list:
        """Entries still awaiting a specialist (``status == "new"``)."""
        with self._lock:
            return [e for e in getattr(self.state, kind) if e.status == "new"]

    def claim(self, kind: SurfaceKind, key: tuple, agent: str):
        """Atomically claim a pending entry for ``agent``.

        Returns the claimed entry, or None if it is missing or already claimed
        (the loser of a race gets None).
        """
        with self._lock:
            entry = self._find(kind, key)
            if entry is None or entry.status != "new":
                return None
            entry.status = "claimed"
            entry.claimed_by = agent
            entry.claimed_at = _now()
            self._save()
            return entry

    def complete(self, kind: SurfaceKind, key: tuple, *, result: Literal["tested", "skipped"] = "tested") -> bool:
        """Mark a claimed entry as done. Returns False if the entry is missing."""
        with self._lock:
            entry = self._find(kind, key)
            if entry is None:
                return False
            entry.status = result
            self._save()
            return True

    def release(self, kind: SurfaceKind, key: tuple) -> bool:
        """Return a claimed entry to the pending pool (specialist failed/aborted)."""
        with self._lock:
            entry = self._find(kind, key)
            if entry is None:
                return False
            entry.status = "new"
            entry.claimed_by = ""
            entry.claimed_at = ""
            self._save()
            return True

    # ---- findings (privileged state) ----
    def record_finding(self, finding: Finding) -> Finding:
        """Record a finding: assign its deterministic id, sticky-merge on
        re-discovery, persist immediately, audit."""
        with self._lock:
            finding = finding.model_copy(update={"id": finding.fingerprint()})
            if not finding.session_id:
                finding.session_id = self.state.session_id
            for i, existing in enumerate(self.state.findings):
                if existing.key() == finding.key():
                    finding = merge_findings(existing, finding)
                    self.state.findings[i] = finding
                    break
            else:
                self.state.findings.append(finding)
            self._save()
        if self._audit:
            self._audit.record_event(
                "finding_recorded",
                id=finding.id,
                title=finding.title,
                vuln_class=finding.vuln_class,
                severity=finding.severity,
                affected_url=finding.affected_url,
                agent=finding.agent,
                confirmed=finding.confirmed,
            )
        return finding

    # ---- inspection ----
    def summary(self) -> dict:
        """Compact view for the orchestrator's planning prompt (§11)."""
        with self._lock:
            s = self.state
            return {
                "target": s.target,
                "counts": {
                    kind: len(getattr(s, kind))
                    for kind in ("urls", "forms", "technologies", "services", "findings")
                },
                "pending": {
                    kind: [list(e.key()) for e in getattr(s, kind) if e.status == "new"]
                    for kind in ("urls", "forms", "services")
                },
                "technologies": [
                    {"name": t.name, "version": t.version, "category": t.category}
                    for t in s.technologies
                ],
                "findings": [
                    {"id": f.id, "title": f.title, "severity": f.severity, "confirmed": f.confirmed}
                    for f in s.findings
                ],
            }

    def save(self) -> None:
        with self._lock:
            self._save()

    # ---- internals (call with the lock held) ----
    def _find(self, kind: SurfaceKind, key: tuple):
        for entry in getattr(self.state, kind):
            if entry.key() == tuple(key):
                return entry
        return None

    def _save(self) -> None:
        self.state.updated_at = _now()
        self.state.save(self.path)
