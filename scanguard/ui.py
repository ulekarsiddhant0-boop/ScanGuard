"""Terminal presentation helpers."""

from __future__ import annotations

import os

from rich.console import Console

RED_SKULL = r"""
        _______
     .-'       '-.
    /   _     _   \
   |   (x)   (x)   |
   |       ^       |
   |    \_____/    |
    \             /
     '-._____.-'
"""


def render_banner(console: Console) -> None:
    """Render the red skull terminal identity."""

    if os.getenv("SCANGUARD_NO_BANNER") == "1":
        return
    console.print(RED_SKULL, style="bold red")
    console.print("[bold red]RED SKULL[/bold red] [white]made by shaurya harkar[/white]")
    console.print(
        "[red]tools:[/red] nmap -> whatweb -> nikto -> nuclei -> curl -> gobuster/feroxbuster\n"
    )
