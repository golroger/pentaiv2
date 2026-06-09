"""Blackboard schemas (§8).

Explicit pydantic models for the attack-surface map (URLs, forms, technologies,
open services) and for findings. Findings are **privileged state** — they are
never summarized away or compressed out, and the merge rule below guarantees a
re-discovery can only strengthen a finding, never weaken it.

Surface entries carry a lifecycle ``status`` (new → claimed → tested/skipped)
that the orchestrator's routing (§11) reads to know what work remains, plus a
stable ``key()`` for deduplication (same idiom as the capability manifest).
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, Field, field_validator


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_DEFAULT_PORTS = {"http": 80, "https": 443}


def url_signature(url: str) -> tuple:
    """Normalized identity of a URL as a *testable endpoint*.

    ``(scheme, host, port, path, sorted query param names)`` — the fragment is
    dropped and query *values* are dropped, so ``/item?id=1`` and ``/item?id=2``
    collapse to one endpoint while ``/users/1`` and ``/users/2`` stay distinct
    (path templating is the recon specialist's job, not the schema's). Default
    ports are normalized: ``http://x/`` == ``http://x:80/``.
    """
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or _DEFAULT_PORTS.get(scheme, 0)
    path = parts.path or "/"
    params = tuple(sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    return (scheme, host, port, path, params)


EntryStatus = Literal["new", "claimed", "tested", "skipped"]

# Lifecycle/provenance fields preserved when an entry is re-posted (a re-crawl
# must never un-claim work or rewrite who discovered something first).
LIFECYCLE_FIELDS = ("status", "claimed_by", "claimed_at", "discovered_by", "discovered_at")


class SurfaceBase(BaseModel):
    """Common lifecycle + provenance fields for every surface entry."""

    discovered_by: str = ""  # agent that posted the entry
    discovered_at: str = Field(default_factory=_now)
    status: EntryStatus = "new"
    claimed_by: str = ""
    claimed_at: str = ""
    note: str = ""


class UrlEntry(SurfaceBase):
    url: str
    status_code: int | None = None
    content_type: str = ""
    source: str = ""  # "crawl" / "sitemap" / "fuzz" / "manual" / ...
    parent_url: str = ""

    def key(self) -> tuple:
        return url_signature(self.url)


class FormInput(BaseModel):
    name: str
    type: str = "text"
    value: str = ""


class FormEntry(SurfaceBase):
    action: str  # absolute URL the form submits to
    method: str = "GET"
    inputs: list[FormInput] = Field(default_factory=list)
    enctype: str = ""
    page_url: str = ""  # where the form was found

    @field_validator("method")
    @classmethod
    def _upper_method(cls, v: str) -> str:
        return v.strip().upper() or "GET"

    def key(self) -> tuple:
        return (url_signature(self.action), self.method, tuple(sorted(i.name for i in self.inputs)))


class TechnologyEntry(SurfaceBase):
    name: str
    version: str = ""
    category: str = ""  # "server" / "framework" / "cms" / "waf" / "language" / "library"
    confidence: float = 1.0
    evidence: str = ""  # the header / fingerprint that proved it
    source_url: str = ""

    def key(self) -> tuple:
        return (self.name.lower(), self.version)


class ServiceEntry(SurfaceBase):
    host: str
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""

    def key(self) -> tuple:
        return (self.host, self.port, self.protocol)


Severity = Literal["info", "low", "medium", "high", "critical"]

_SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Finding(BaseModel):
    """A confirmed or suspected vulnerability. Privileged state (§8)."""

    id: str = ""  # deterministic fingerprint of key(), filled on record
    title: str
    vuln_class: str  # "sqli", "xss_reflected", "idor", ... (documented vocabulary)
    severity: Severity = "info"
    affected_url: str
    parameter: str = ""
    http_method: str = ""
    description: str = ""
    evidence: str = ""  # raw proof: payload + observed response excerpt
    reproduction: str = ""  # repro steps / curl command for the reporter
    confirmed: bool = False  # validated vs suspected
    remediation: str = ""  # the reporter may fill this later
    agent: str = ""
    session_id: str = ""
    discovered_at: str = Field(default_factory=_now)
    updated_at: str = Field(default_factory=_now)

    def key(self) -> tuple:
        return (self.vuln_class, url_signature(self.affected_url), self.parameter)

    def fingerprint(self) -> str:
        blob = json.dumps(self.key(), sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()[:12]


def merge_findings(existing: Finding, incoming: Finding) -> Finding:
    """Sticky merge: a re-discovery can strengthen a finding, never weaken it.

    ``confirmed=True`` is never downgraded, severity takes the max, the earliest
    ``discovered_at`` is kept, ``updated_at`` is refreshed.
    """
    merged = incoming.model_copy(
        update={
            "id": existing.id or incoming.id,
            "confirmed": existing.confirmed or incoming.confirmed,
            "severity": max(existing.severity, incoming.severity, key=_SEVERITY_RANK.__getitem__),
            "discovered_at": min(existing.discovered_at, incoming.discovered_at),
            "updated_at": _now(),
        }
    )
    return merged


class BlackboardState(BaseModel):
    """The persisted per-session knowledge store."""

    session_id: str = ""
    target: str = ""
    scope_fingerprint: str = ""
    created_at: str = Field(default_factory=_now)
    updated_at: str = Field(default_factory=_now)
    urls: list[UrlEntry] = Field(default_factory=list)
    forms: list[FormEntry] = Field(default_factory=list)
    technologies: list[TechnologyEntry] = Field(default_factory=list)
    services: list[ServiceEntry] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

    # ---- persistence ----
    @classmethod
    def load(cls, path: str | Path) -> "BlackboardState":
        p = Path(path)
        if not p.exists():
            return cls()
        return cls.model_validate_json(p.read_text(encoding="utf-8"))

    def save(self, path: str | Path) -> None:
        # Atomic replace: findings are privileged, a crash mid-write must never
        # leave a corrupt blackboard.json behind.
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, p)
