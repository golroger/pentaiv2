"""Tool risk registry (§2, §9).

Maps every tool name to a risk level the approval policy keys off. Genuinely
destructive tools (code execution, brute force, package installs) always
require tactical approval; read-only probes do not. Unknown tools are treated
as destructive — **fail-closed** — so a new tool cannot bypass approval by
simply not being registered.

Phase 3 tool definitions import :data:`RiskLevel` from here (one-way
dependency: tools know their risk, the approval layer never imports tools).
"""

from __future__ import annotations

from typing import Literal

RiskLevel = Literal["safe", "destructive"]

TOOL_RISK: dict[str, RiskLevel] = {
    # Code execution / environment mutation — sandbox-only and always gated.
    "run_bash": "destructive",
    "run_python": "destructive",
    "install_package": "destructive",
    # Brute force can lock accounts or take a live service down.
    "brute_force_login": "destructive",
    "brute_force_service": "destructive",
    # Read-only recon / probes.
    "http_request": "safe",
    "crawl_website": "safe",
    "analyze_headers": "safe",
    "detect_technologies": "safe",
    "analyze_ssl": "safe",
    "fuzz_directories": "safe",
    "scan_ports": "safe",
    # Web tests confirmed with benign reads (non-destructive default posture, §12).
    "test_sqli": "safe",
    "test_xss": "safe",
    "check_csrf": "safe",
    "check_open_redirect": "safe",
    # Meta.
    "record_finding": "safe",
    "read_blackboard": "safe",
}


def risk_of(tool: str) -> RiskLevel:
    """Risk level for ``tool``; unknown tools are destructive (fail-closed)."""
    return TOOL_RISK.get(tool, "destructive")
