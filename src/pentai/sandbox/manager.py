"""Sandbox lifecycle manager (§6, §7).

One warm hardened container per session. The workload container shares the
network namespace of a NET_ADMIN **gateway** container that enforces the
allow-only-scope egress filter, so the workload itself never holds NET_ADMIN.
``run_python`` / ``run_bash`` are ``docker exec`` calls into the warm workload —
milliseconds, not per-call cold starts.

Teardown removes both containers and the ephemeral /work volume but **keeps the
persistent capability volume** so cross-session capability is not lost (§7).

Docker access is lazy-imported so the rest of the package imports cleanly on
hosts without the Docker SDK or a running daemon; failures raise
:class:`SandboxUnavailable` with actionable guidance.
"""

from __future__ import annotations

import io
import shlex
import tarfile
import time
from dataclasses import dataclass

from pentai.config import Settings
from pentai.sandbox.egress import EgressPolicy
from pentai.sandbox.hardening import HardeningProfile
from pentai.sandbox.volumes import (
    CAPABILITY_MOUNT,
    WORK_MOUNT,
    volume_spec,
    work_volume_name,
)
from pentai.scope.enforcer import Resolver
from pentai.scope.model import ScopeDeclaration


class SandboxUnavailable(RuntimeError):
    """Docker SDK missing or daemon unreachable."""


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


def _require_docker():
    try:
        import docker  # type: ignore
    except ImportError as exc:  # pragma: no cover - env dependent
        raise SandboxUnavailable(
            "The 'docker' Python SDK is not installed (pip install -e .)."
        ) from exc
    try:
        client = docker.from_env()
        client.ping()
    except Exception as exc:  # pragma: no cover - env dependent
        raise SandboxUnavailable(
            "Cannot reach the Docker daemon. On Windows+WSL2, enable Docker "
            "Desktop's WSL integration for this distro."
        ) from exc
    return client


class SandboxManager:
    """Manages the per-session gateway + workload container pair."""

    def __init__(
        self,
        settings: Settings,
        scope: ScopeDeclaration,
        session_id: str,
        *,
        resolver: Resolver | None = None,
    ):
        self.settings = settings
        self.scope = scope
        self.session_id = session_id
        self._resolver = resolver
        self._client = None
        self._gateway = None
        self._workload = None

    # ---- lifecycle ----
    @property
    def client(self):
        if self._client is None:
            self._client = _require_docker()
        return self._client

    def ensure_network(self) -> None:
        """Create the dedicated bridge network if missing (idempotent)."""
        name = self.settings.sandbox_network
        existing = self.client.networks.list(names=[name])
        if not existing:
            self.client.networks.create(name, driver="bridge")

    def ensure_capability_volume(self) -> None:
        """Create the persistent capability volume if missing (idempotent)."""
        import docker.errors  # type: ignore

        name = self.settings.capability_volume
        try:
            self.client.volumes.get(name)
        except docker.errors.NotFound:
            self.client.volumes.create(name)

    def start(self) -> None:
        """Start the gateway then the workload sharing its network namespace."""
        self.ensure_network()
        self.ensure_capability_volume()

        policy = EgressPolicy.from_scope(
            self.scope,
            dns_resolver=self.settings.egress_dns,
            resolver=self._resolver,
        )

        # 1) Gateway: the only NET_ADMIN container; applies the egress filter.
        self._gateway = self.client.containers.run(
            self.settings.gateway_image,
            name=f"pentai-gw-{self.session_id}",
            detach=True,
            cap_add=["NET_ADMIN"],
            security_opt=["no-new-privileges"],
            network=self.settings.sandbox_network,
            environment=policy.gateway_env(),
            mem_limit="128m",
            pids_limit=64,
        )
        self._wait_for_egress()

        # 2) Workload: hardened, joins the gateway's filtered network namespace.
        profile = HardeningProfile.from_settings(self.settings)
        run_kwargs = profile.run_kwargs()
        self._workload = self.client.containers.run(
            self.settings.sandbox_image,
            name=f"pentai-sbx-{self.session_id}",
            network_mode=f"container:{self._gateway.id}",
            volumes=volume_spec(self.settings, self.session_id),
            **run_kwargs,
        )

    def _wait_for_egress(self, timeout: float = 15.0) -> None:
        """Block until the gateway has applied its ruleset."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._gateway.reload()
            logs = self._gateway.logs().decode("utf-8", "replace")
            if "active ruleset" in logs:
                return
            if self._gateway.status not in {"running", "created"}:
                raise SandboxUnavailable(
                    f"egress gateway exited early:\n{logs}"
                )
            time.sleep(0.25)
        raise SandboxUnavailable("egress gateway did not apply rules in time")

    # ---- execution ----
    def _ensure_started(self):
        if self._workload is None:
            raise SandboxUnavailable("sandbox not started; call start() first")

    def _exec(self, cmd: list[str], *, user: str = "agent", workdir: str = WORK_MOUNT) -> ExecResult:
        self._ensure_started()
        res = self._workload.exec_run(
            cmd, user=user, workdir=workdir, demux=True, tty=False
        )
        stdout, stderr = res.output if isinstance(res.output, tuple) else (res.output, b"")
        return ExecResult(
            exit_code=res.exit_code,
            stdout=(stdout or b"").decode("utf-8", "replace"),
            stderr=(stderr or b"").decode("utf-8", "replace"),
        )

    def run_bash(self, script: str, *, workdir: str = WORK_MOUNT) -> ExecResult:
        """Execute a bash script inside the sandbox (unprivileged 'agent' user)."""
        return self._exec(["bash", "-lc", script], workdir=workdir)

    def run_python(self, code: str, *, workdir: str = WORK_MOUNT) -> ExecResult:
        """Execute Python code inside the sandbox by writing it to /work first."""
        self._copy_text(f"{workdir}/_pentai_snippet.py", code)
        return self._exec(["python3", "_pentai_snippet.py"], workdir=workdir)

    def install_apt(self, package: str) -> ExecResult:
        """Install an apt package (root, inside the user-namespaced container)."""
        return self._exec(
            ["bash", "-lc", f"apt-get update && apt-get install -y --no-install-recommends {shlex.quote(package)}"],
            user="root",
        )

    def install_pip(self, package: str) -> ExecResult:
        return self._exec(["pip3", "install", "--no-cache-dir", package], user="agent")

    def which(self, binary: str) -> bool:
        return self._exec(["bash", "-lc", f"command -v {shlex.quote(binary)}"]).ok

    def _copy_text(self, dest_path: str, content: str) -> None:
        """Write a text file into the container via the archive API."""
        self._ensure_started()
        data = content.encode("utf-8")
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as tar:
            info = tarfile.TarInfo(name=dest_path.rsplit("/", 1)[-1])
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        stream.seek(0)
        parent = dest_path.rsplit("/", 1)[0] or "/"
        self._workload.put_archive(parent, stream.getvalue())

    # ---- teardown ----
    def teardown(self) -> None:
        """Remove workload + gateway + ephemeral /work volume. Keeps capability."""
        for container in (self._workload, self._gateway):
            if container is None:
                continue
            try:
                container.remove(force=True)
            except Exception:
                pass
        self._workload = self._gateway = None
        try:
            self.client.volumes.get(work_volume_name(self.session_id)).remove(force=True)
        except Exception:
            pass

    def __enter__(self) -> "SandboxManager":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.teardown()
