"""Entry point and CLI argument parser for SiteProbe."""

import argparse
import asyncio
import logging
import os
import sys
import webbrowser
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

# Ensure siteprobe/ is on sys.path when invoked as `python main.py`
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import AuditConfig
from modules import (
    accessibility,
    api_surface,
    ceo_report,
    content_quality,
    cookies,
    cors,
    crawler,
    csp,
    dns_security,
    favicon_pwa,
    headers,
    html_quality,
    i18n,
    js_cve,
    performance,
    privacy_consent,
    rdap,
    redirect_hygiene,
    rich_results,
    securitytxt,
    sensitive_files,
    seo,
    sri,
    ssl,
    tech_fingerprint,
    transport,
    xss,
)
from utils.colors import console, esc, print_banner, print_section, status_badge
from utils.http import HttpClient
from utils.logger import setup_logger

ModuleRunner = Callable[[AuditConfig, HttpClient, Any], Coroutine[Any, Any, dict[str, Any]]]

# Display names used for fallback results when a module crashes.
MODULE_DISPLAY_NAMES: dict[str, str] = {
    "seo": "SEO & Indexability",
    "ssl": "SSL / TLS Security",
    "headers": "HTTP Security Headers",
    "xss": "XSS & Injection Scanner",
    "crawler": "Crawler & Broken Links",
    "performance": "Performance & Loading",
    "accessibility": "Accessibility (WCAG 2.1)",
    "dns-security": "DNS & Email Security",
    "tech-fingerprint": "Technology Fingerprint",
    "sensitive-files": "Sensitive File Exposure",
    "cors": "CORS Audit",
    "content-quality": "Content Quality & Freshness",
    "rich-results": "Rich Results Validator",
    "redirect-hygiene": "Redirect & URL Hygiene",
    "favicon-pwa": "Favicon & PWA Readiness",
    "privacy-consent": "Privacy & Consent Signals",
    "csp": "CSP Deep Analyzer",
    "html-quality": "HTML Quality & Standards",
    "sri": "Subresource Integrity",
    "securitytxt": "security.txt (RFC 9116)",
    "js-cve": "Client-Side JS Library CVEs",
    "cookies": "Cookie & Session Security",
    "rdap": "RDAP Domain Intelligence",
    "api-surface": "API Surface Recon",
    "i18n": "Internationalization (i18n)",
    "transport": "Transport & Protocols",
}

AVAILABLE_MODULES: dict[str, ModuleRunner] = {
    "seo": seo.run,
    "ssl": ssl.run,
    "headers": headers.run,
    "xss": xss.run,
    "crawler": crawler.run,
    "performance": performance.run,
    "accessibility": accessibility.run,
    "dns-security": dns_security.run,
    "tech-fingerprint": tech_fingerprint.run,
    "sensitive-files": sensitive_files.run,
    "cors": cors.run,
    "content-quality": content_quality.run,
    "rich-results": rich_results.run,
    "redirect-hygiene": redirect_hygiene.run,
    "favicon-pwa": favicon_pwa.run,
    "privacy-consent": privacy_consent.run,
    "csp": csp.run,
    "html-quality": html_quality.run,
    "sri": sri.run,
    "securitytxt": securitytxt.run,
    "js-cve": js_cve.run,
    "cookies": cookies.run,
    "rdap": rdap.run,
    "api-surface": api_surface.run,
    "i18n": i18n.run,
    "transport": transport.run,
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
        help="Run all audit modules (SEO, SSL, Headers, XSS, Crawler, Performance, Accessibility, DNS Security, Tech Fingerprint, Sensitive Files, CORS, Content Quality, Rich Results, Redirect Hygiene, Favicon/PWA, Privacy, CSP, HTML Quality, SRI, security.txt, JS CVEs, Cookies, RDAP, API Surface, i18n, Transport)",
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
        default=100,
        help="Maximum pages to crawl in crawler module (default: 100)",
    )
    parser.add_argument(
        "--ignore-robots",
        action="store_true",
        help="Ignore robots.txt rules when crawling (use only with authorization)",
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Enable active injection tests (sends test payloads to the target; use only with authorization)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP request timeout in seconds (default: 15.0)",
    )
    parser.add_argument(
        "--format",
        nargs="+",
        choices=["html", "json", "pdf", "terminal", "all"],
        default=["all"],
        help="Report output format(s): html json pdf terminal or all (default: all)",
    )
    parser.add_argument(
        "--psi-key",
        default=None,
        help="Google PageSpeed Insights API key (or set GOOGLE_PSI_KEY env var)",
    )
    parser.add_argument(
        "--skip-external",
        action="store_true",
        help="Skip third-party API calls (Google PageSpeed Insights, crt.sh CT logs); audit direct requests only",
    )
    parser.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        help="Do not verify TLS certificates (use only for testing; reports will show FAIL on cert trust)",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Auto-open the HTML report in a browser after generation",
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
    print_section(f"{result.get('module', 'Module')} ({result.get('score', 0)}/100)")
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("Check", style="bold white", width=26)
    table.add_column("Status", justify="center", width=8)
    table.add_column("Detail")
    table.add_column("Recommendation", style="muted")

    for item in result.get("findings", []):
        table.add_row(
            esc(item.get("check", "Unknown check")),
            status_badge(str(item.get("status", "INFO"))),
            esc(item.get("detail", "")),
            esc(item.get("recommendation", "")),
        )
    console.print(table)


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEVERITY_STYLES = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "bold yellow",
    "Low": "cyan",
}


def _render_vulnerability_report(results: list[dict[str, Any]]) -> None:
    """Print the consolidated vulnerability table (URL, parameter, type, severity, fix)."""
    vulns: list[dict[str, Any]] = []
    required = ("url", "parameter", "type", "fix")
    for res in results:
        for finding in res.get("findings", []):
            severity = str(finding.get("severity", "")).strip().title()
            # Only true vulnerability records carry the full table contract;
            # other modules' severity-tagged findings (e.g. headers) do not fit here.
            if severity in SEVERITY_ORDER and all(finding.get(key) for key in required):
                finding = {**finding, "severity": severity}
                vulns.append(finding)
    if not vulns:
        return
    vulns.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    print_section("SiteProbe Vulnerability Report")
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("URL", style="bold white", overflow="fold", max_width=42)
    table.add_column("Parameter", overflow="fold", max_width=18)
    table.add_column("Type", overflow="fold", max_width=30)
    table.add_column("Severity", justify="center", width=10)
    table.add_column("Fix", style="muted", overflow="fold")
    for finding in vulns:
        severity = finding["severity"]
        styled = f"[{SEVERITY_STYLES[severity]}]{severity}[/{SEVERITY_STYLES[severity]}]"
        table.add_row(
            esc(finding.get("url", "")),
            esc(finding.get("parameter", "")),
            esc(finding.get("type", "")),
            styled,
            esc(finding.get("fix", "")),
        )
    console.print(table)


def _render_crawler_report(results: list[dict[str, Any]]) -> None:
    """Print crawl map, broken link table, and asset size report for the crawler module."""
    for res in results:
        metrics = res.get("metrics", {})
        if "crawl_map" not in metrics:
            continue

        # Table 1 — Crawl map
        print_section("Crawl Map")
        map_table = Table(show_header=True, header_style="bold cyan", expand=True)
        map_table.add_column("URL", overflow="fold", max_width=60)
        map_table.add_column("Depth", justify="center", width=6)
        map_table.add_column("Status", justify="center", width=8)
        map_table.add_column("Hops", justify="center", width=6)
        for entry in metrics.get("crawl_map", []):
            depth = entry["depth"]
            depth_style = "bold red" if isinstance(depth, int) and depth > 3 else "white"
            map_table.add_row(
                esc(entry["url"]),
                f"[{depth_style}]{depth}[/{depth_style}]",
                str(entry["status"]),
                str(entry.get("hops", 0)),
            )
        console.print(map_table)

        # Table 2 — Broken links
        broken = metrics.get("broken_links", [])
        print_section(f"Broken Links ({len(broken)})")
        if broken:
            broken_table = Table(show_header=True, header_style="bold cyan", expand=True)
            broken_table.add_column("URL", overflow="fold", max_width=55)
            broken_table.add_column("Type", justify="center", width=10)
            broken_table.add_column("Status", justify="center", width=8)
            broken_table.add_column("Found On", overflow="fold", max_width=45)
            for item in broken:
                broken_table.add_row(
                    esc(item["url"]),
                    esc(item.get("type", "")),
                    esc(item.get("status", "")),
                    esc(item.get("source", "")),
                )
            console.print(broken_table)
        else:
            console.print("[success]No broken links detected.[/success]")

        # Table 3 — Asset size report
        assets = metrics.get("assets", [])
        large = [a for a in assets if a.get("flag")]
        print_section(f"Asset Size Report ({len(assets)} checked, {len(large)} large)")
        if assets:
            asset_table = Table(show_header=True, header_style="bold cyan", expand=True)
            asset_table.add_column("Asset URL", overflow="fold", max_width=55)
            asset_table.add_column("Type", justify="center", width=12)
            asset_table.add_column("Size (KB)", justify="right", width=10)
            asset_table.add_column("Flag", max_width=28)
            for asset in assets:
                flag = asset.get("flag", "")
                styled_flag = f"[bold red]{esc(flag)}[/bold red]" if flag else "[muted]—[/muted]"
                asset_table.add_row(
                    esc(asset["url"]),
                    esc(asset["type"]),
                    str(asset.get("size_kb", 0)),
                    styled_flag,
                )
            console.print(asset_table)
        else:
            console.print("[muted]No assets found on crawled pages.[/muted]")


async def run_audit(args: argparse.Namespace) -> int:
    """Execute selected SiteProbe audit modules and generate reports."""
    requested = set(args.format)
    if "all" in requested:
        report_formats = ["html", "json", "pdf", "terminal"]
    else:
        report_formats = [fmt for fmt in ("html", "json", "pdf", "terminal") if fmt in requested]
    config = AuditConfig(
        target_url=args.url,
        timeout=args.timeout,
        max_crawl_pages=args.max_pages,
        report_formats=report_formats,
        verbose=args.verbose,
        active=args.active,
        ignore_robots=args.ignore_robots,
        psi_api_key=args.psi_key or os.environ.get("GOOGLE_PSI_KEY"),
        verify_ssl=not args.insecure,
        skip_external=args.skip_external,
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
    print_banner(config.display_url, mode=mode_label)
    if args.insecure:
        console.print(
            "[warning]--insecure: TLS certificate verification is DISABLED for this run.[/warning]"
        )
    if config.skip_external:
        console.print(
            "[muted]--skip-external: third-party API calls (PageSpeed Insights, crt.sh) disabled.[/muted]"
        )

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
                try:
                    res = await runner(config, http, logger)
                except Exception as exc:  # audit must survive a module crash
                    logger.exception("Module %s crashed", name)
                    res = {
                        "module": MODULE_DISPLAY_NAMES.get(name, name),
                        "score": 0,
                        "status": "FAIL",
                        "findings": [
                            {
                                "check": "Module Error",
                                "status": "FAIL",
                                "detail": f"Module crashed unexpectedly: {exc}",
                                "recommendation": "This is a SiteProbe bug — please report it with the log output.",
                            }
                        ],
                        "metrics": {},
                    }
                    progress.update(task_id, description=f"[error]Failed {name}[/error]")
                else:
                    progress.update(task_id, description=f"[success]Completed {name}[/success]")
                finally:
                    progress.stop_task(task_id)
                results.append(res)

    for res in results:
        _render_module_findings(res)
    _render_crawler_report(results)
    _render_vulnerability_report(results)

    try:
        generated = ceo_report.generate_report(config, results)
    except Exception as exc:
        logger.exception("Report generation failed")
        console.print(f"[error]Report generation failed:[/error] {exc}")
        return 1
    for fmt, path in generated.items():
        console.print(f"[success]Saved {fmt.upper()} report:[/success] {path}")

    if args.open and "html" in generated:
        try:
            opened = webbrowser.open(generated["html"].resolve().as_uri())
            if not opened:
                console.print(
                    "[warning]No browser available; open the HTML report manually.[/warning]"
                )
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            console.print(f"[warning]Could not open browser: {esc(exc)}[/warning]")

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
    except Exception as exc:  # never dump a raw traceback on the user's terminal
        logging.getLogger("siteprobe").exception("Unhandled error")
        console.print(f"[error]Unexpected error:[/error] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
