"""Volume layout for the sandbox (§6, §7).

Two mounts only, beyond the read-only root:

* ``/work`` — ephemeral per-session scratch (a named volume torn down with the
  session) for run-local files.
* the **persistent capability volume** at ``/capability`` — agent-authored
  venv, wordlists, and custom exploit scripts that must survive teardown so the
  agent accumulates capability across sessions. This is the only mount that
  persists; nothing else is host-mounted.
"""

from __future__ import annotations

from pentai.config import Settings

WORK_MOUNT = "/work"
CAPABILITY_MOUNT = "/capability"


def volume_spec(settings: Settings, session_id: str) -> dict[str, dict]:
    """docker-py ``volumes`` mapping for the workload container."""
    work_volume = f"pentai-work-{session_id}"
    return {
        work_volume: {"bind": WORK_MOUNT, "mode": "rw"},
        settings.capability_volume: {"bind": CAPABILITY_MOUNT, "mode": "rw"},
    }


def work_volume_name(session_id: str) -> str:
    return f"pentai-work-{session_id}"
