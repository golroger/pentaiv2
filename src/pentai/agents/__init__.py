"""Agent roster (§9) — specialists built from the shared skill template."""

from pentai.agents.base import AgentResult, SpecialistAgent
from pentai.agents.injection import injection_agent
from pentai.agents.recon import recon_agent

# Registry the orchestrator dispatches by name. Remaining web specialists,
# the network specialist, and the reporter (Phase 5+) register here as built.
SPECIALIST_FACTORIES = {
    "recon": recon_agent,
    "injection": injection_agent,
}

__all__ = [
    "SpecialistAgent",
    "AgentResult",
    "recon_agent",
    "injection_agent",
    "SPECIALIST_FACTORIES",
]
