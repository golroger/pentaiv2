"""Interactive Rich approval prompt (§2).

Renders the request as a panel and asks for a verdict. ``input_fn`` is
injectable for non-interactive/test use, exactly like
``Attestation.confirm_interactive``.
"""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from pentai.approval.policy import ApprovalRequest, Verdict

_HELP = "[a]pprove / [s]kip / [A]pprove-all-for-session / [q]uit"

_WORDS: dict[str, Verdict] = {
    "a": "approve",
    "approve": "approve",
    "s": "skip",
    "skip": "skip",
    "all": "approve_all",
    "approve-all": "approve_all",
    "approve_all": "approve_all",
    "q": "quit",
    "quit": "quit",
}


class RichPrompter:
    """Callable ``ApprovalRequest -> Verdict`` backed by a Rich console."""

    def __init__(self, console: Console | None = None, input_fn=input):
        self._console = console or Console()
        self._input_fn = input_fn

    def __call__(self, request: ApprovalRequest) -> Verdict:
        self._console.print(self._render(request))
        while True:
            raw = self._input_fn(f"{_HELP}: ").strip()
            if raw == "A":  # capital A is the approve-all shortcut
                return "approve_all"
            verdict = _WORDS.get(raw.lower())
            if verdict is not None:
                return verdict
            self._console.print(f"[red]Unrecognized answer; choose {escape(_HELP)}[/red]")

    def _render(self, request: ApprovalRequest) -> Panel:
        color = "red" if request.risk == "destructive" else "yellow"
        table = Table.grid(padding=(0, 1))
        table.add_row("[bold]Action[/bold]", escape(request.action))
        if request.agent:
            table.add_row("[bold]Agent[/bold]", escape(request.agent))
        if request.detail:
            table.add_row("[bold]Detail[/bold]", escape(request.detail))
        for field, value in request.context.items():
            table.add_row(f"[bold]{escape(field)}[/bold]", escape(str(value)))
        title = f"[{color}]{request.kind.upper()} APPROVAL — {request.risk}[/{color}]"
        return Panel(table, title=title, border_style=color)
