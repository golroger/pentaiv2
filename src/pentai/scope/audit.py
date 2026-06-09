"""Append-only audit log (§5).

Every target touched is recorded with a timestamp, the deciding scope
fingerprint, the resolved IPs, and the allow/deny outcome. The log is JSON Lines
(one event per line) so it is append-only, greppable, and tamper-evident by
position. This is both responsible practice and a defense point.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from pentai.scope.enforcer import Decision


class AuditLog:
    """Thread-safe JSON-Lines audit writer."""

    def __init__(self, path: str | Path, *, scope_fingerprint: str = "", session_id: str = ""):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._scope_fingerprint = scope_fingerprint
        self._session_id = session_id

    def _write(self, event: dict) -> None:
        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self._session_id,
            "scope_fingerprint": self._scope_fingerprint,
            **event,
        }
        line = json.dumps(event, sort_keys=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def record_decision(self, decision: Decision, *, tool: str = "", agent: str = "") -> None:
        self._write({
            "kind": "scope_decision",
            "tool": tool,
            "agent": agent,
            "target": decision.target,
            "host": decision.host,
            "port": decision.port,
            "resolved_ips": decision.resolved_ips,
            "allowed": decision.allowed,
            "reason": decision.reason,
        })

    def record_event(self, kind: str, **fields) -> None:
        self._write({"kind": kind, **fields})
