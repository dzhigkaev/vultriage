"""Rich terminal table renderer (the default, human-facing view)."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from vultriage.models import Finding, Priority
from vultriage.prioritize import assign_priority

_PRIORITY_STYLE = {
    Priority.P0: "bold white on red",
    Priority.P1: "bold red",
    Priority.P2: "yellow",
    Priority.P3: "dim",
}


def _fmt_pct(value: float | None) -> str:
    return f"{value * 100:.0f}%" if value is not None else "-"


def _fmt_num(value: float | None) -> str:
    return f"{value:.1f}" if value is not None else "-"


def render_table(findings: list[Finding], console: Console, top: int | None = None) -> None:
    shown = findings[:top] if top else findings

    table = Table(title="vultriage — prioritized findings", header_style="bold")
    table.add_column("Pri")
    table.add_column("CVE", no_wrap=True)
    table.add_column("Sev")
    table.add_column("CVSS", justify="right")
    table.add_column("EPSS", justify="right")
    table.add_column("KEV", justify="center")
    table.add_column("Package")
    table.add_column("Fix")

    for f in shown:
        priority = assign_priority(f)
        table.add_row(
            f"[{_PRIORITY_STYLE[priority]}] {priority.label} [/]",
            f.cve_id,
            f.severity.label,
            _fmt_num(f.normalized_cvss),
            _fmt_pct(f.epss_score),
            "🔥" if f.is_kev else "",
            f"{f.package_name} {f.package_version}",
            f.fix_version or "—",
        )

    console.print(table)
    _print_summary(findings, console, shown_count=len(shown))


def _print_summary(findings: list[Finding], console: Console, shown_count: int) -> None:
    total = len(findings)
    kev = sum(1 for f in findings if f.is_kev)
    counts: dict[Priority, int] = {}
    for f in findings:
        p = assign_priority(f)
        counts[p] = counts.get(p, 0) + 1
    order = [Priority.P0, Priority.P1, Priority.P2, Priority.P3]
    parts = " · ".join(f"{p.label}: {counts.get(p, 0)}" for p in order)
    if shown_count < total:
        console.print(f"\nShowing top {shown_count} of {total} findings.")
    console.print(f"[bold]{total}[/] findings · [red]{kev}[/] on CISA KEV · {parts}")
