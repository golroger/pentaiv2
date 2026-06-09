"""Capability store (§7).

Wraps the manifest with provisioning, idempotent installs, inspection, and
reset. Provisioning runs the approved manifest into a freshly started sandbox up
front; ``install_package`` is idempotent (checks the manifest AND the live
environment, so it never redundantly reinstalls what is already present).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pentai.capability.manifest import CapabilityManifest, ManifestEntry, PackageKind
from pentai.config import Settings


@dataclass
class ProvisionResult:
    installed: list[str]
    skipped: list[str]
    failed: list[str]


class CapabilityStore:
    """Persistent capability state rooted at ``~/.pentai/capability/``."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.root: Path = settings.capability_dir
        self.manifest_path = self.root / "manifest.json"
        self.manifest = CapabilityManifest.load(self.manifest_path)

    # ---- manifest ops ----
    def save(self) -> None:
        self.manifest.save(self.manifest_path)

    def record(
        self,
        kind: PackageKind,
        name: str,
        *,
        session: str = "",
        target: str = "",
        approved: bool = False,
        note: str = "",
    ) -> ManifestEntry:
        """Record (or update) a learned capability. ``approved=False`` => pending
        operator promotion."""
        entry = ManifestEntry(
            kind=kind, name=name, approved=approved,
            source_session=session, source_target=target, note=note,
        )
        self.manifest.upsert(entry)
        self.save()
        return entry

    # ---- provisioning into a fresh sandbox ----
    def _is_present(self, sandbox, entry: ManifestEntry) -> bool:
        """Live-environment check so we skip what the base image already ships."""
        if entry.kind == "apt":
            return sandbox._exec(["dpkg", "-s", entry.name], user="root").ok
        if entry.kind == "pip":
            return sandbox._exec(["pip3", "show", entry.name]).ok
        if entry.kind == "nse":
            return sandbox.which("nmap") and sandbox._exec(
                ["bash", "-lc", f"ls /usr/share/nmap/scripts/{entry.name}*"]
            ).ok
        return False

    def provision(self, sandbox) -> ProvisionResult:
        """Install all *approved* manifest entries into a started sandbox,
        skipping anything already present (idempotent)."""
        installed, skipped, failed = [], [], []
        for entry in self.manifest.approved_entries():
            label = f"{entry.kind}:{entry.name}"
            if self._is_present(sandbox, entry):
                skipped.append(label)
                continue
            if entry.kind == "apt":
                res = sandbox.install_apt(entry.name)
            elif entry.kind == "pip":
                res = sandbox.install_pip(entry.name)
            else:  # nse scripts ship with nmap; nothing to install standalone
                skipped.append(label)
                continue
            (installed if res.ok else failed).append(label)
        return ProvisionResult(installed=installed, skipped=skipped, failed=failed)

    def ensure_installed(self, sandbox, kind: PackageKind, name: str) -> bool:
        """Idempotent install used by the install_package tool. Returns True if
        present after the call. Does not auto-approve persistence."""
        entry = ManifestEntry(kind=kind, name=name)
        if self._is_present(sandbox, entry):
            return True
        if kind == "apt":
            return sandbox.install_apt(name).ok
        if kind == "pip":
            return sandbox.install_pip(name).ok
        return False

    # ---- inspection / reset (capability inspector command, §11) ----
    def inspect(self) -> dict:
        return {
            "manifest_path": str(self.manifest_path),
            "capability_volume": self.settings.capability_volume,
            "approved": [e.model_dump() for e in self.manifest.approved_entries()],
            "pending": [e.model_dump() for e in self.manifest.pending_entries()],
        }

    def reset(self) -> None:
        """Clear the manifest. The named volume is reset separately (it holds
        agent-authored artifacts); operator confirms in the REPL command."""
        self.manifest = CapabilityManifest()
        self.save()
