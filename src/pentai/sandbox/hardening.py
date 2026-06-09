"""Container hardening profile (§6).

Translates the configured posture into docker-py ``run`` kwargs. The defaults
are deny-by-default: drop ALL capabilities, forbid privilege escalation, limit
resources, and mount root read-only. NET_RAW is added back only when the
operator opts in for an engagement that needs SYN scans / raw-socket NSE;
NET_ADMIN is never added to the workload (egress filtering lives in the gateway).
"""

from __future__ import annotations

from dataclasses import dataclass

from pentai.config import Settings


@dataclass
class HardeningProfile:
    memory: str = "1g"
    cpus: float = 2.0
    pids_limit: int = 512
    allow_net_raw: bool = False

    @classmethod
    def from_settings(cls, settings: Settings) -> "HardeningProfile":
        return cls(
            memory=settings.sandbox_memory,
            cpus=settings.sandbox_cpus,
            pids_limit=settings.sandbox_pids_limit,
            allow_net_raw=settings.allow_net_raw,
        )

    @property
    def cap_add(self) -> list[str]:
        # NET_RAW only, and only on explicit opt-in. Never NET_ADMIN.
        return ["NET_RAW"] if self.allow_net_raw else []

    def run_kwargs(self) -> dict:
        """docker-py kwargs applying the hardening posture.

        ``network_mode`` and volumes are supplied by the manager so the workload
        joins the gateway namespace and mounts /work + the capability volume.
        """
        return {
            "cap_drop": ["ALL"],
            "cap_add": self.cap_add,
            "security_opt": ["no-new-privileges"],
            "read_only": True,
            # Writable scratch even with read-only root (kept small).
            "tmpfs": {"/tmp": "size=256m,mode=1777"},
            "mem_limit": self.memory,
            "nano_cpus": int(self.cpus * 1_000_000_000),
            "pids_limit": self.pids_limit,
            "detach": True,
            "tty": False,
            "stdin_open": False,
        }
