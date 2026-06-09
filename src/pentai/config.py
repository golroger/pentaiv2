"""Central configuration (§4, §6, §11).

`Settings` is a pydantic-settings model populated from environment variables
(prefix ``PENTAI_``) and an optional ``.env`` file. It carries provider/model
tiering, sandbox hardening flags, operating controls, and the state-directory
layout. Construct once via :func:`get_settings` and pass it down explicitly so
the configuration has a single, inspectable source.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _expand(path: str | Path) -> Path:
    """Expand ``~`` and environment variables to an absolute path."""
    return Path(os.path.expandvars(os.path.expanduser(str(path)))).resolve()


class Settings(BaseSettings):
    """Process-wide configuration.

    Most fields map 1:1 onto the variables documented in ``.env.example``.
    """

    model_config = SettingsConfigDict(
        env_prefix="PENTAI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ---- LLM provider keys (no PENTAI_ prefix — conventional names) ----
    google_api_key: str = Field(default="", alias="GOOGLE_API_KEY")
    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    ollama_host: str = Field(default="http://localhost:11434", alias="OLLAMA_HOST")

    # ---- Provider / model tiering (§4, §11) ----
    specialist_provider: str = "gemini"
    specialist_model: str = "gemini-2.5-flash"
    orchestrator_provider: str = "openai"
    orchestrator_model: str = "gpt-4.1"
    fallback_provider: str = "ollama"
    fallback_model: str = "llama3.3"

    # ---- Sandbox hardening (§6) ----
    sandbox_image: str = "pentai-sandbox:latest"
    # NET_RAW is an explicit per-engagement opt-in. NET_ADMIN is never granted
    # to the workload container (egress filtering happens in a separate gateway).
    allow_net_raw: bool = False
    sandbox_memory: str = "1g"
    sandbox_cpus: float = 2.0
    sandbox_pids_limit: int = 512
    sandbox_network: str = "pentai-net"
    egress_dns: str = "127.0.0.11"
    # Image carrying the NET_ADMIN egress gateway (alpine + iptables).
    gateway_image: str = "pentai-gateway:latest"

    # ---- Operating controls (§11) ----
    # Explicit yolo opt-in (§2): skip approval prompts entirely. Auto-approved
    # actions are still recorded in the audit log.
    auto_approve: bool = False
    throttle_rps: float = 4.0
    throttle_jitter: float = 0.4
    budget_max_turns: int = 200
    budget_max_wall_seconds: int = 3600
    budget_max_cost_usd: float = 5.0
    # Per-call tool output cap protecting the context window (§12).
    tool_output_max_chars: int = 8000

    # ---- Paths ----
    home: Path = Field(default=Path("~/.pentai"))

    # ---- Deferred cloud sync ----
    sync_enabled: bool = False
    supabase_url: str = Field(default="", alias="SUPABASE_URL")
    supabase_key: str = Field(default="", alias="SUPABASE_KEY")

    @field_validator("home", mode="before")
    @classmethod
    def _expand_home(cls, v: str | Path) -> Path:
        return _expand(v)

    # ---- Derived directory layout ----
    @property
    def sessions_dir(self) -> Path:
        return self.home / "sessions"

    @property
    def capability_dir(self) -> Path:
        return self.home / "capability"

    @property
    def audit_dir(self) -> Path:
        return self.home / "audit"

    @property
    def checkpoint_db(self) -> Path:
        return self.home / "checkpoints.sqlite"

    @property
    def capability_volume(self) -> str:
        """Name of the persistent Docker volume for agent-authored artifacts (§7)."""
        return "pentai-capability"

    def ensure_dirs(self) -> None:
        """Create the state directory tree if missing (idempotent)."""
        for d in (self.home, self.sessions_dir, self.capability_dir, self.audit_dir):
            d.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached process-wide settings instance."""
    return Settings()
