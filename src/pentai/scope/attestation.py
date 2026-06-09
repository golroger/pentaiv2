"""Authorization attestation (§5).

At session start the operator must confirm they own or have written permission
to test the declared scope. The confirmation is recorded (who, when, what scope,
free-text reference such as an engagement ID) and travels with the session so
the audit trail can always answer "under which authorization was this run?".
"""

from __future__ import annotations

import getpass
import hashlib
import json
import socket
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from pentai.scope.model import ScopeDeclaration


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AttestationRecord(BaseModel):
    """Immutable record of an operator's authorization for a scope."""

    session_id: str
    operator: str
    host: str
    timestamp: str = Field(default_factory=_now)
    reference: str = ""  # engagement ID / ticket / written-permission pointer
    scope_fingerprint: str
    scope: ScopeDeclaration

    @staticmethod
    def fingerprint(scope: ScopeDeclaration) -> str:
        blob = json.dumps(scope.model_dump(), sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()[:16]


class Attestation:
    """Builds and persists :class:`AttestationRecord` instances."""

    PROMPT = (
        "I confirm I own or have written authorization to test every target in "
        "the declared scope, and accept responsibility for this engagement."
    )

    @classmethod
    def build(
        cls,
        session_id: str,
        scope: ScopeDeclaration,
        *,
        reference: str = "",
        operator: str | None = None,
    ) -> AttestationRecord:
        return AttestationRecord(
            session_id=session_id,
            operator=operator or getpass.getuser(),
            host=socket.gethostname(),
            reference=reference,
            scope_fingerprint=AttestationRecord.fingerprint(scope),
            scope=scope,
        )

    @staticmethod
    def save(record: AttestationRecord, session_dir: Path) -> Path:
        session_dir.mkdir(parents=True, exist_ok=True)
        path = session_dir / "attestation.json"
        path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        return path

    @staticmethod
    def confirm_interactive(
        session_id: str,
        scope: ScopeDeclaration,
        *,
        reference: str = "",
        input_fn=input,
    ) -> AttestationRecord | None:
        """Prompt the operator to attest. Returns the record on ``y``/``yes``.

        ``input_fn`` is injectable for non-interactive/test use.
        """
        print(Attestation.PROMPT)
        answer = input_fn("Type 'yes' to attest authorization: ").strip().lower()
        if answer not in {"y", "yes"}:
            return None
        return Attestation.build(session_id, scope, reference=reference)
