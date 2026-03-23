#!/usr/bin/env python3
"""QUASAR — CLI entry point for BlackDuck vulnerability scanning."""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console
from rich.table import Table

from blackduck_scanner import __version__
from blackduck_scanner.config import Config
from blackduck_scanner.orchestrator import run_scan
from blackduck_scanner.utils import load_urls_from_file, setup_logging

console = Console()


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="QUASAR — BlackDuck Vulnerability Scanner & Report Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py --input urls.txt --output report.json
  python scanner.py --urls https://blackduck.example.com/projects/my-service
  python scanner.py --input urls.txt --format json csv md --parallel 5
  python scanner.py --input urls.txt --headless
        """,
    )

    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    # Input sources
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        "--input", "-i",
        metavar="FILE",
        help="Path to file containing dashboard URLs (one per line, or JSON array)",
    )
    input_group.add_argument(
        "--urls", "-u",
        nargs="+",
        metavar="URL",
        help="One or more BlackDuck dashboard URLs",
    )

    # Output
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        default=None,
        help="Output file path (default: output/report.<format>)",
    )
    parser.add_argument(
        "--format", "-f",
        nargs="+",
        choices=["json", "csv", "md", "markdown"],
        default=["json", "csv", "md"],
        help="Output formats (default: json csv md)",
    )

    # Authentication
    parser.add_argument(
        "--headless",
        action="store_true",
        default=None,
        help="Run browser in headless mode (default: from env or true)",
    )
    parser.add_argument(
        "--no-headless",
        action="store_true",
        help="Run browser in headed mode (visible window)",
    )

    # Tuning
    parser.add_argument(
        "--parallel", "-p",
        type=int,
        default=None,
        metavar="N",
        help="Max parallel browser contexts (default: from env or 3)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=None,
        metavar="N",
        help="Max retries per service on transient failure (default: from env or 3)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        metavar="MS",
        help="Browser timeout in milliseconds (default: from env or 60000)",
    )

    # Verbosity
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging",
    )

    return parser


def _apply_cli_overrides(config: Config, args: argparse.Namespace) -> Config:
    """Apply CLI argument overrides to config (returns new Config since it's frozen)."""
    overrides: dict = {}

    if args.no_headless:
        overrides["headless"] = False
    elif args.headless:
        overrides["headless"] = True

    if args.parallel is not None:
        overrides["max_parallel"] = args.parallel
    if args.retries is not None:
        overrides["max_retries"] = args.retries
    if args.timeout is not None:
        overrides["browser_timeout_ms"] = args.timeout

    if not overrides:
        return config

    # Rebuild Config with overrides
    from dataclasses import asdict
    current = asdict(config)
    current.update(overrides)
    return Config(**current)


def _print_summary(result) -> None:
    """Print a rich summary table to the console."""
    table = Table(title="QUASAR Scan Summary", show_lines=True)
    table.add_column("Service", style="cyan", no_wrap=True)
    table.add_column("Critical", style="red", justify="center")
    table.add_column("High", style="bright_red", justify="center")
    table.add_column("Medium", style="yellow", justify="center")
    table.add_column("Low", style="green", justify="center")
    table.add_column("Total", style="bold", justify="center")
    table.add_column("Status", justify="center")

    for svc in result.services:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for v in svc.vulnerabilities:
            if v.severity in counts:
                counts[v.severity] += 1
        total = len(svc.vulnerabilities)
        status = "❌ Error" if svc.error else "✅ OK"
        table.add_row(
            svc.service,
            str(counts["Critical"]),
            str(counts["High"]),
            str(counts["Medium"]),
            str(counts["Low"]),
            str(total),
            status,
        )

    console.print()
    console.print(table)
    console.print(f"\n[bold]Total services:[/bold] {result.total_services}")
    console.print(f"[bold]Total vulnerabilities:[/bold] {result.total_vulnerabilities}")


async def async_main(args: argparse.Namespace) -> int:
    """Async main entry point."""
    setup_logging(verbose=args.verbose)

    # Load URLs
    if args.input:
        try:
            urls = load_urls_from_file(args.input)
        except (FileNotFoundError, ValueError) as exc:
            console.print(f"[red]Error loading URLs: {exc}[/red]")
            return 1
    else:
        urls = args.urls

    if not urls:
        console.print("[red]No URLs provided.[/red]")
        return 1

    console.print(f"[bold cyan]QUASAR v{__version__}[/bold cyan] — BlackDuck Vulnerability Scanner")
    console.print(f"Scanning {len(urls)} service(s)...\n")

    # Build config with CLI overrides
    config = Config()
    config = _apply_cli_overrides(config, args)

    # Validate
    errors = config.validate()
    if errors:
        for e in errors:
            console.print(f"[red]Config error: {e}[/red]")
        console.print(
            "\n[yellow]Set BLACKDUCK_USERNAME and BLACKDUCK_PASSWORD "
            "environment variables or in a .env file.[/yellow]"
        )
        return 1

    # Run scan
    try:
        result = await run_scan(
            urls=urls,
            config=config,
            output_formats=args.format,
            output_file=args.output,
        )
    except Exception as exc:
        console.print(f"[red]Scan failed: {exc}[/red]")
        return 1

    # Print summary
    _print_summary(result)

    # Report any errors
    failed = [svc for svc in result.services if svc.error]
    if failed:
        console.print(f"\n[yellow]⚠ {len(failed)} service(s) had errors:[/yellow]")
        for svc in failed:
            console.print(f"  [red]• {svc.service}: {svc.error}[/red]")

    return 0 if not failed else 2  # Exit 2 = partial failure


def main() -> None:
    """Synchronous CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    try:
        exit_code = asyncio.run(async_main(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        exit_code = 130

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
