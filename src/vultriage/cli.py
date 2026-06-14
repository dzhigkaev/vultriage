"""Command-line interface for vultriage."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from vultriage import __version__
from vultriage.core import triage
from vultriage.models import Severity
from vultriage.parsers import UnknownFormatError
from vultriage.policy import Condition, evaluate, parse_condition
from vultriage.report import FORMATS, render
from vultriage.report.json import render_json
from vultriage.report.markdown import render_markdown
from vultriage.runner import TrivyNotFoundError, TrivyRunError, run_trivy
from vultriage.suppressions import SuppressionSet

EXIT_OK = 0
EXIT_VIOLATIONS = 1
EXIT_ERROR = 2

_SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_DEFAULT_CACHE = Path.home() / ".cache" / "vultriage"
_DEFAULT_IGNORE_FILE = ".vultriage-ignore.yaml"


@click.group()
@click.version_option(__version__, prog_name="vultriage")
def cli() -> None:
    """Triage container vulnerability scanner output."""


@cli.command("triage")
@click.argument("input_file", type=click.Path(dir_okay=False), required=False)
@click.option("--image", "-i", help="Run Trivy on this image instead of reading a file.")
@click.option(
    "--source",
    type=click.Choice(["trivy", "grype", "sarif"]),
    help="Force the input parser instead of autodetecting.",
)
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(FORMATS),
    default="table",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output", "-o",
    type=click.Path(dir_okay=False, writable=True),
    help="Write report to a file instead of stdout.",
)
@click.option("--offline", is_flag=True, help="Skip EPSS/KEV enrichment (no network).")
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITIES, case_sensitive=False),
    default="UNKNOWN",
    help="Drop findings below this severity before triage.",
)
@click.option("--top", "-n", type=int, help="Show only the top N findings in the report.")
@click.option(
    "--fail-on",
    multiple=True,
    metavar="COND",
    help="Fail (exit 1) if any finding matches. Repeatable. "
    "e.g. kev, severity:CRITICAL, cvss:9.0, epss:0.5",
)
@click.option(
    "--ignore",
    multiple=True,
    metavar="CVE",
    help="Suppress a CVE id. Repeatable. e.g. --ignore CVE-2021-44228",
)
@click.option(
    "--ignore-file",
    type=click.Path(dir_okay=False),
    help=f"YAML suppression file (default: {_DEFAULT_IGNORE_FILE} if present).",
)
@click.option("--no-cache", is_flag=True, help="Disable the on-disk KEV cache.")
@click.option(
    "--cache-dir",
    type=click.Path(file_okay=False),
    default=str(_DEFAULT_CACHE),
    show_default=True,
    help="Directory for the KEV cache.",
)
@click.option("--trivy-path", default="trivy", show_default=True, help="Path to Trivy binary.")
def triage_cmd(
    input_file: str | None,
    image: str | None,
    source: str | None,
    fmt: str,
    output: str | None,
    offline: bool,
    min_severity: str,
    top: int | None,
    fail_on: tuple[str, ...],
    ignore: tuple[str, ...],
    ignore_file: str | None,
    no_cache: bool,
    cache_dir: str,
    trivy_path: str,
) -> None:
    """Triage scanner output from INPUT_FILE (or '-' for stdin), or via --image."""
    console = Console()
    err = Console(stderr=True)

    # Parse policy conditions up front so bad input fails fast.
    try:
        conditions: list[Condition] = [parse_condition(c) for c in fail_on]
    except ValueError as exc:
        err.print(f"[red]error:[/] {exc}")
        sys.exit(EXIT_ERROR)

    # Assemble suppressions from the file (explicit or default) plus --ignore flags.
    try:
        suppressions = _load_suppressions(ignore_file, ignore)
    except (FileNotFoundError, ValueError) as exc:
        err.print(f"[red]error:[/] {exc}")
        sys.exit(EXIT_ERROR)
    for stale in suppressions.expired():
        err.print(f"[yellow]warning:[/] suppression for {stale.cve} expired ({stale.expires})")

    # Load scanner JSON from the chosen source.
    try:
        data = _load_input(input_file, image, trivy_path)
    except (TrivyNotFoundError, TrivyRunError, FileNotFoundError, json.JSONDecodeError) as exc:
        err.print(f"[red]error:[/] {exc}")
        sys.exit(EXIT_ERROR)
    except click.UsageError:
        raise

    # Run the pipeline.
    try:
        report = triage(
            data,
            source=source,
            offline=offline,
            min_severity=Severity.from_string(min_severity),
            cache_dir=None if no_cache else Path(cache_dir),
            suppressions=suppressions,
        )
    except UnknownFormatError as exc:
        err.print(f"[red]error:[/] {exc}")
        sys.exit(EXIT_ERROR)

    if report.enrichment.error and not offline:
        err.print(
            f"[yellow]warning:[/] enrichment skipped ({report.enrichment.error}); "
            "results ranked by severity/CVSS only."
        )

    if report.suppressed:
        err.print(f"[dim]{report.suppressed} finding(s) suppressed.[/]")

    _emit(report.findings, fmt, console, output, top)

    # Policy gate.
    if conditions:
        violations = evaluate(report.findings, conditions)
        if violations:
            err.print(
                f"\n[red]policy: {len(violations)} finding(s) violate "
                f"--fail-on[/] ({', '.join(sorted({v.condition for v in violations}))})"
            )
            sys.exit(EXIT_VIOLATIONS)

    sys.exit(EXIT_OK)


def _load_suppressions(ignore_file: str | None, ignore: tuple[str, ...]) -> SuppressionSet:
    """Combine a suppression file (explicit, or the default if present) with --ignore CVEs."""
    suppressions = SuppressionSet()
    path = Path(ignore_file) if ignore_file else Path(_DEFAULT_IGNORE_FILE)
    if ignore_file and not path.exists():
        raise FileNotFoundError(f"ignore file not found: {ignore_file}")
    if path.exists():
        suppressions = SuppressionSet.from_file(path)
    if ignore:
        suppressions = suppressions.merged(SuppressionSet.from_cves(list(ignore)))
    return suppressions


def _load_input(input_file: str | None, image: str | None, trivy_path: str) -> Any:
    if image:
        return run_trivy(image, trivy_path=trivy_path)
    if input_file in (None, ""):
        raise click.UsageError("Provide an INPUT_FILE, '-' for stdin, or --image.")
    if input_file == "-":
        return json.loads(sys.stdin.read())
    return json.loads(Path(input_file).read_text())


def _emit(
    findings: list,
    fmt: str,
    console: Console,
    output: str | None,
    top: int | None,
) -> None:
    if output:
        if fmt == "json":
            text = render_json(findings)
        elif fmt == "markdown":
            text = render_markdown(findings, top=top)
        else:  # render the table to a plain-text file
            file_console = Console(file=open(output, "w"), width=120)  # noqa: SIM115
            render(findings, "table", file_console, top=top)
            file_console.file.close()
            return
        Path(output).write_text(text)
        console.print(f"Wrote {fmt} report to {output}")
    else:
        render(findings, fmt, console, top=top)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
