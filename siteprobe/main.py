"""Entry point and CLI argument parser for SiteProbe."""

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any, Callable, Coroutine

from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

# Ensure siteprobe/ is on sys.path when invoked as `python main.py`
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import AuditConfig
from modules import ceo_report, crawler, headers, performance, seo, ssl, xss
from utils.colors import console, print_banner, print_section, status_badge
from utils.http import HttpClient
from utils.logger import setup_logger

ModuleRunner = Callable[[AuditConfig, HttpClient, Any], Coroutine[Any, Any, dict[str, Any]]]

AVAILABLE_MODULES: dict[str, ModuleRunner] = {
    "seo": seo.run,
    "ssl": ssl.run,
    "headers": headers.run,
    "xss": xss.run,
    "crawler": crawler.run,
    "performance": performance.run,
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="siteprobe",
        description="SiteProbe — Modular CLI Website Audit Tool",
    )
    parser.add_argument(
        "--url",
        required=True,
        help="Target website URL (e.g. https://example.com)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run all audit modules (SEO, SSL, Headers, XSS, Crawler, Performance)",
    )
    parser.add_argument(
        "--modules",
        nargs="+",
        choices=list(AVAILABLE_MODULES.keys()),
        help="Specific modules to run (space-separated)",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=25,
        help="Maximum pages to crawl in crawler module (default: 25)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP request timeout in seconds (default: 15.0)",
    )
    parser.add_argument(
        "--format",
        choices=["html", "json", "both"],
        default="both",
        help="Report output format (default: both)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )
    return parser.parse_args(argv)


def _render_module_findings(result: dict[str, Any]) -> None:
    """Print a compact Rich table for a single module's findings."""
    print_section(f"{result['module']} ({result['score']}/100)")
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("Check", style="bold white", width=26)
    table.add_column("Status", justify="center", width=8)
    table.add_column("Detail")
    table.add_column("Recommendation", style="muted")

    for item in result.get("findings", []):
        table.add_row(
            item["check"],
            status_badge(item["status"]),
            item["detail"],
            item["recommendation"],
        )
    console.print(table)


async def run_audit(args: argparse.Namespace) -> int:
    """Execute selected SiteProbe audit modules and generate reports."""
    report_formats = ["html", "json"] if args.format == "both" else [args.format]
    config = AuditConfig(
        target_url=args.url,
        timeout=args.timeout,
        max_crawl_pages=args.max_pages,
        report_formats=report_formats,
        verbose=args.verbose,
    )
    logger = setup_logger(
        log_file=config.report_dir / "siteprobe.log",
        verbose=config.verbose,
    )

    selected_names = (
        list(AVAILABLE_MODULES.keys())
        if args.full or not args.modules
        else args.modules
    )
    mode_label = "full" if len(selected_names) == len(AVAILABLE_MODULES) else ",".join(selected_names)
    print_banner(config.target_url, mode=mode_label)

    results: list[dict[str, Any]] = []
    async with HttpClient(config) as http:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            for name in selected_names:
                task_id = progress.add_task(f"Running {name} module...", total=None)
                runner = AVAILABLE_MODULES[name]
                res = await runner(config, http, logger)
                results.append(res)
                progress.update(task_id, description=f"[success]Completed {name}[/success]")
                progress.stop_task(task_id)

    for res in results:
        _render_module_findings(res)

    generated = ceo_report.generate_report(config, results)
    for fmt, path in generated.items():
        console.print(f"[success]Saved {fmt.upper()} report:[/success] {path}")

    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    try:
        return asyncio.run(run_audit(args))
    except ValueError as exc:
        console.print(f"[error]Configuration error:[/error] {exc}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[warning]Audit interrupted by user.[/warning]")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
