"""Executive summary and HTML/JSON report generator for SiteProbe."""

import datetime
import html
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.panel import Panel
from rich.table import Table

from config import AuditConfig
from utils.colors import console, status_badge


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def generate_report(
    config: AuditConfig,
    results: list[dict[str, Any]],
) -> dict[str, Path]:
    """Render terminal summary and write JSON and HTML reports."""
    overall_score = (
        round(sum(r["score"] for r in results) / len(results)) if results else 0
    )
    grade = _grade(overall_score)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    host = (urlparse(config.target_url).hostname or "target").replace(":", "_")

    summary_payload = {
        "tool": "SiteProbe",
        "version": "1.0.0",
        "target_url": config.target_url,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "overall_score": overall_score,
        "grade": grade,
        "modules": results,
    }

    # Terminal executive summary
    table = Table(
        title="SiteProbe Executive Audit Summary",
        show_header=True,
        header_style="bold bright_blue",
    )
    table.add_column("Module", style="bold white")
    table.add_column("Status", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Key Finding", style="muted")

    for mod in results:
        key_finding = mod["findings"][0]["detail"] if mod.get("findings") else "—"
        table.add_row(
            mod["module"],
            status_badge(mod["status"]),
            f"{mod['score']}/100",
            key_finding[:70],
        )

    console.print()
    console.print(table)
    console.print(
        Panel(
            f"[bold]Overall Score:[/bold] [accent]{overall_score}/100[/accent]  "
            f"[bold]Grade:[/bold] [accent]{grade}[/accent]",
            border_style="bright_blue",
            title="CEO Summary",
        )
    )

    generated_files: dict[str, Path] = {}

    if "json" in config.report_formats:
        json_path = config.report_dir / f"siteprobe_{host}_{timestamp}.json"
        json_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")
        generated_files["json"] = json_path

    if "html" in config.report_formats:
        html_path = config.report_dir / f"siteprobe_{host}_{timestamp}.html"
        html_path.write_text(_build_html(summary_payload), encoding="utf-8")
        generated_files["html"] = html_path

    return generated_files


def _build_html(payload: dict[str, Any]) -> str:
    """Build a self-contained HTML audit report."""
    rows = []
    for mod in payload["modules"]:
        findings_html = "".join(
            f"<tr>"
            f"<td>{html.escape(f['check'])}</td>"
            f"<td class='status-{html.escape(f['status'].lower())}'>{html.escape(f['status'])}</td>"
            f"<td>{html.escape(f['detail'])}</td>"
            f"<td>{html.escape(f['recommendation'])}</td>"
            f"</tr>"
            for f in mod.get("findings", [])
        )
        rows.append(
            f"<section class='module'>"
            f"<h2>{html.escape(mod['module'])} — {mod['score']}/100 ({html.escape(mod['status'])})</h2>"
            f"<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{findings_html}</tbody></table>"
            f"</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SiteProbe Audit Report — {html.escape(payload['target_url'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1000px; color: #1f2937; background: #f9fafb; }}
  header {{ background: #111827; color: #f9fafb; padding: 1.5rem 2rem; border-radius: 8px; margin-bottom: 1.5rem; }}
  .score {{ font-size: 1.5rem; font-weight: 700; color: #38bdf8; }}
  .module {{ background: #ffffff; padding: 1.25rem 1.5rem; border-radius: 8px; margin-bottom: 1rem; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #e5e7eb; }}
  th {{ background: #f3f4f6; }}
  .status-pass {{ color: #059669; font-weight: 700; }}
  .status-warn {{ color: #d97706; font-weight: 700; }}
  .status-fail {{ color: #dc2626; font-weight: 700; }}
  .status-info {{ color: #2563eb; font-weight: 700; }}
</style>
</head>
<body>
<header>
  <h1>SiteProbe Website Audit Report</h1>
  <p>Target: <strong>{html.escape(payload['target_url'])}</strong> | Generated: {html.escape(payload['generated_at_utc'])}</p>
  <div class="score">Overall Score: {payload['overall_score']}/100 (Grade {html.escape(payload['grade'])})</div>
</header>
{''.join(rows)}
</body>
</html>
"""
