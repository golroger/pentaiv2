# PentAI v2

Multi-agent autonomous web-application penetration-testing agent
(orchestrator-workers + blackboard). Master's PFE re-architecture of the v1
single-loop agent, built for **parallelism** and **specialization**.

> **Authorized testing only.** PentAI operates only against targets you own or
> have **written permission** to test, plus locally-deployed intentionally-
> vulnerable apps. Scope is enforced centrally at the application layer *and* at
> the sandbox network boundary; the operator attests authorization at session
> start and every target touched is audit-logged.

## Status

Built incrementally, phase by phase. **Phases 1–3 are complete.**

**Phase 1 — security foundation:**

- **Scope** (`src/pentai/scope/`) — one `ScopeDeclaration` is the single source
  of truth, consumed by both the app-layer enforcer (resolve-to-IP + redirect-
  hop revalidation) and the sandbox egress filter. Plus attestation + an
  append-only JSON-Lines audit log.
- **Sandbox** (`src/pentai/sandbox/`) — one warm hardened container per session
  (`cap-drop ALL`, `no-new-privileges`, resource limits, read-only root +
  writable `/work`). Egress is allow-only-scope, enforced by a separate
  `NET_ADMIN` **gateway** whose network namespace the workload shares — so the
  workload never holds `NET_ADMIN`. `NET_RAW` is an explicit per-engagement
  opt-in.
- **Capability store** (`src/pentai/capability/`) — declarative manifest of
  learned tools (no `docker commit`), idempotent provisioning, provenance tags,
  inspect/reset.

**Phase 2 — coordination & control:**

- **Blackboard** (`src/pentai/blackboard/`) — the shared per-session knowledge
  store: attack-surface map (URLs, forms, technologies, services) with a
  claim/complete lifecycle, plus privileged findings that a re-discovery can
  only strengthen. Persisted to `~/.pentai/sessions/<id>/blackboard.json` for
  resume-without-re-recon.
- **Approval** (`src/pentai/approval/`) — human-in-the-loop on destructive
  actions: strategic (specialist dispatch) and tactical (risky tools) approval
  with approve / skip / approve-all-for-session / quit, fail-closed tool risk,
  and an explicit `PENTAI_AUTO_APPROVE` yolo opt-in. Every decision is audited.

**Phase 3 — orchestrator + recon:**

- **LLM layer** (`src/pentai/llm/`) — one-command multi-provider chat models
  (Gemini / Groq / Ollama / OpenAI) with lazy imports.
- **Tools** (`src/pentai/tools/`) — scope-gated, throttled, approval-checked
  tool dispatch; the recon toolset (`crawl_website`, `analyze_headers`,
  `detect_technologies`, `analyze_ssl`, `fuzz_directories`, `scan_ports`,
  `http_request`) posts discoveries to the blackboard.
- **Agents** (`src/pentai/agents/`) — the recon specialist on a shared,
  persistence-first skill template (sliding-window scratch; findings never
  summarized).
- **Orchestrator** (`src/pentai/orchestrator/`) — a LangGraph `StateGraph`
  (plan → dispatch → loop) routing over the blackboard, with a global
  termination budget and a LangGraph `interrupt()` approval prompter.

**Phase 4 — first web specialist end-to-end:**

- **Offensive + sandbox tools** (`src/pentai/tools/offensive.py`,
  `sandbox_tools.py`) — `test_sqli` (non-destructive error-based +
  boolean-blind detection, GET/POST), `record_finding`, and the destructive,
  approval-gated `run_bash` / `run_python` sandbox tools.
- **Injection specialist** (`src/pentai/agents/injection.py`) — depth on SQL
  injection with the §10 fallback chain in its persona; least-privilege
  toolset.
- **Surface fan-out routing** (`src/pentai/orchestrator/routing.py`) — the
  orchestrator routes recon → injection over the injectable surface (forms and
  parameterized URLs), handing the specialist a concrete target list.

Runs end-to-end: recon maps the surface, the injection specialist confirms SQLi
and records findings to the blackboard.

Later phases: remaining web specialists (XSS/CSRF, auth) → network specialist →
reporter → persistence/sync/REPL polish.

## Requirements

- Python 3.10+
- Windows + WSL2 + **Docker Desktop with WSL integration enabled** (the sandbox
  and validation targets run as containers). Verify with `docker info`.
- Recommended Docker daemon hardening: enable **userns-remap** in
  `daemon.json` (`{"userns-remap": "default"}`) so `install_package`'s apt
  (container-root) maps to an unprivileged host UID.

## Install

```bash
pip install -e .            # core
pip install -e ".[dev]"     # + pytest
```

## Running the Docker test targets (§12)

```bash
# 1) Vulnerable validation targets on a dedicated bridge network
docker compose -f docker/targets/docker-compose.yml up -d
#    DVWA       → http://localhost:8081   (172.30.0.10)
#    Juice Shop → http://localhost:3000   (172.30.0.11)

# 2) Build the sandbox + egress gateway images
bash docker/build.sh
```

## Phase-1 verification

```bash
# Unit tests (no Docker needed) — scope enforcement + manifest idempotency
pytest tests/unit -v

# Dual-layer scope checkpoint (needs Docker + built images):
# in-scope succeeds; out-of-scope dies at the egress boundary.
python -m pentai.sandbox.check \
  --scope scope.example.txt \
  --in-scope  http://172.30.0.10/ \
  --out-of-scope http://1.1.1.1/
```

Expected: the in-scope request returns an HTTP code; the out-of-scope request is
**BLOCKED** (no response / curl exit ≠ 0), and the printed capability set shows
`cap-drop ALL` in effect.

## Configuration

Copy `.env.example` → `.env` and fill in the provider keys you use (Gemini /
Groq / OpenAI; Ollama needs none). Copy `scope.example.txt` → `scope.txt` and
declare your engagement scope. See `src/pentai/config.py` for all settings.
