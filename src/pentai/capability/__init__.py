"""Persistent capability layer (§7).

Separates the *container instance* (ephemeral, per-session, clean) from the
*capability store* (persistent, cross-session). The store is the agent's "own
space": a declarative manifest of learned tools plus a persistent named volume
for agent-authored artifacts. Each fresh session container provisions from the
manifest up front (layer-cached → fast), so teardown loses nothing and the
environment stays reproducible, inspectable, and one-command resettable — no
``docker commit`` black box.

Technique memory and operator-gated promotion build on this core in later
phases (``technique_memory.py``, ``promotion.py``).
"""

from pentai.capability.manifest import CapabilityManifest, ManifestEntry
from pentai.capability.store import CapabilityStore

__all__ = ["CapabilityManifest", "ManifestEntry", "CapabilityStore"]
