"""Tools layer (§9) — least-privilege, scope-gated agent capabilities.

Every tool is a :class:`~pentai.tools.registry.ToolSpec` executed through
:meth:`~pentai.tools.context.ToolContext.dispatch`, which applies tactical
approval, the app-layer scope check, throttling, and output truncation before
the tool runs. Recon tools post discoveries to the blackboard (§8).
"""

from pentai.tools.context import ToolContext
from pentai.tools.http import http_request, scoped_request, summarize_response
from pentai.tools.offensive import RECORD_FINDING, TEST_SQLI, record_finding, test_sqli
from pentai.tools.recon import RECON_TOOLS
from pentai.tools.registry import ToolSpec, spec
from pentai.tools.sandbox_tools import RUN_BASH, RUN_PYTHON
from pentai.tools.throttle import Throttle

__all__ = [
    "ToolContext",
    "ToolSpec",
    "spec",
    "Throttle",
    "RECON_TOOLS",
    "TEST_SQLI",
    "RECORD_FINDING",
    "RUN_BASH",
    "RUN_PYTHON",
    "test_sqli",
    "record_finding",
    "scoped_request",
    "http_request",
    "summarize_response",
]
