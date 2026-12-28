"""CLI entry point for Wazuh5-Ops Toolkit."""

from __future__ import annotations

import typer

from . import __version__

app = typer.Typer(
    name="w5-ops",
    help="Wazuh 4.x -> 5.0 decoder auto-splitter, Sigma replay, and CISA KEV/EPSS triage.",
    add_completion=False,
)


@app.callback()
def _root() -> None:
    """Wazuh5-Ops Toolkit CLI."""


@app.command()
def version() -> None:
    """Print w5-ops version."""
    typer.echo(f"w5-ops {__version__}")


def main() -> None:
    app()
