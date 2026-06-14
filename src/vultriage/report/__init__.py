"""Report rendering in multiple formats."""

from __future__ import annotations

from rich.console import Console

from vultriage.models import Finding

from .json import finding_to_dict, render_json
from .markdown import render_markdown
from .table import render_table

__all__ = ["finding_to_dict", "render", "render_json", "render_markdown", "render_table"]

FORMATS = ("table", "json", "markdown")


def render(
    findings: list[Finding],
    fmt: str,
    console: Console,
    top: int | None = None,
) -> None:
    """Render findings to the console in the requested format."""
    if fmt == "table":
        render_table(findings, console, top=top)
    elif fmt == "json":
        console.print(render_json(findings), markup=False, highlight=False)
    elif fmt == "markdown":
        console.print(render_markdown(findings, top=top), markup=False, highlight=False)
    else:  # pragma: no cover - guarded by click.Choice
        raise ValueError(f"Unknown format: {fmt!r}")
