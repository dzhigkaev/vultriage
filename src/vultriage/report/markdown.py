"""Markdown report renderer (great for PR comments and CI job summaries)."""

from __future__ import annotations

from vultriage.models import Finding
from vultriage.prioritize import assign_priority


def _fmt_pct(value: float | None) -> str:
    return f"{value * 100:.0f}%" if value is not None else "-"


def _fmt_num(value: float | None) -> str:
    return f"{value:.1f}" if value is not None else "-"


def render_markdown(findings: list[Finding], top: int | None = None) -> str:
    shown = findings[:top] if top else findings
    lines: list[str] = ["# vultriage report", ""]

    total = len(findings)
    kev = sum(1 for f in findings if f.is_kev)
    counts: dict[str, int] = {}
    for f in findings:
        label = assign_priority(f).label
        counts[label] = counts.get(label, 0) + 1
    badge = " · ".join(f"{p}: {counts.get(p, 0)}" for p in ("P0", "P1", "P2", "P3"))
    lines.append(f"**{total} findings** ({kev} on CISA KEV) — {badge}")
    lines.append("")

    if not shown:
        lines.append("_No findings._")
        return "\n".join(lines)

    if top and top < total:
        lines.append(f"Showing top {top} of {total}.")
        lines.append("")

    lines.append("| Pri | CVE | Severity | EPSS | KEV | Package | Fix |")
    lines.append("|-----|-----|----------|------|-----|---------|-----|")
    for f in shown:
        fix = f.fix_version or "—"
        kev_mark = "✅" if f.is_kev else ""
        cve = f"[{f.cve_id}]({f.primary_url})" if f.primary_url else f.cve_id
        lines.append(
            f"| {assign_priority(f).label} | {cve} | {f.severity.label} | "
            f"{_fmt_pct(f.epss_score)} | {kev_mark} | "
            f"{f.package_name} {f.package_version} | {fix} |"
        )
    return "\n".join(lines)
