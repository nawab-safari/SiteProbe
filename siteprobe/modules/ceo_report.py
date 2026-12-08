"""Executive audit report for SiteProbe: terminal output + HTML/JSON/PDF files."""

import datetime
import html
import json
import textwrap
from pathlib import Path
from typing import Any

from config import AuditConfig
from rich.panel import Panel
from rich.table import Table
from utils.colors import console, esc, status_badge

WEIGHTS = {
    "SEO": 0.25,
    "Security": 0.35,
    "Performance": 0.20,
    "Accessibility": 0.10,
    "Crawlability": 0.10,
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# --------------------------------------------------------------------------
# Summary computation
# --------------------------------------------------------------------------


def _find_module(results: list[dict[str, Any]], prefix: str) -> dict[str, Any] | None:
    prefix = prefix.lower()
    for res in results:
        if res.get("module", "").lower().startswith(prefix):
            return res
    return None


def _short_module(name: str) -> str:
    mapping = [
        ("seo", "SEO"),
        ("ssl", "SSL"),
        ("http security headers", "Headers"),
        ("xss", "XSS"),
        ("crawler", "Crawler"),
        ("performance", "Performance"),
        ("accessibility", "Accessibility"),
        ("dns", "DNS & Email"),
        ("technology fingerprint", "Tech Fingerprint"),
        ("sensitive file", "Sensitive Files"),
        ("cors audit", "CORS"),
        ("content quality", "Content Quality"),
        ("rich results", "Rich Results"),
        ("redirect & url", "Redirect Hygiene"),
        ("favicon", "Favicon & PWA"),
        ("privacy", "Privacy"),
        ("csp", "CSP"),
        ("html quality", "HTML Quality"),
        ("subresource integrity", "SRI"),
        ("security.txt", "security.txt"),
        ("client-side js", "JS CVEs"),
        ("cookie", "Cookies"),
        ("rdap", "RDAP"),
        ("api surface", "API Surface"),
        ("internationalization", "i18n"),
        ("transport", "Transport"),
    ]
    lowered = name.lower()
    for prefix, short in mapping:
        if lowered.startswith(prefix):
            return short
    return name.split("(")[0].strip()


def _severity_rank(finding: dict[str, Any]) -> int:
    sev = str(finding.get("severity", "")).lower()
    return SEVERITY_RANK.get(sev, 2)


def _accessibility_score(seo: dict[str, Any] | None) -> float:
    """Accessibility proxy: image-alt coverage from the SEO module's findings."""
    if not seo:
        return 100.0
    for finding in seo.get("findings", []):
        if "image alt" in finding.get("check", "").lower():
            return {"PASS": 100.0, "WARN": 50.0, "FAIL": 0.0}.get(finding.get("status", "PASS"), 100.0)
    return 100.0


def _compute_summary(config: AuditConfig, results: list[dict[str, Any]]) -> dict[str, Any]:
    seo = _find_module(results, "seo")
    content_quality = _find_module(results, "content quality")
    rich_results = _find_module(results, "rich results")
    favicon_pwa = _find_module(results, "favicon")
    i18n = _find_module(results, "internationalization")
    ssl_ = _find_module(results, "ssl")
    headers = _find_module(results, "http security headers")
    xss = _find_module(results, "xss")
    dns_security = _find_module(results, "dns")
    tech_fingerprint = _find_module(results, "technology fingerprint")
    sensitive_files = _find_module(results, "sensitive file")
    cors = _find_module(results, "cors audit")
    privacy_consent = _find_module(results, "privacy")
    csp = _find_module(results, "csp")
    sri = _find_module(results, "subresource integrity")
    js_cve = _find_module(results, "client-side js")
    cookies = _find_module(results, "cookie")
    api_surface = _find_module(results, "api surface")
    rdap = _find_module(results, "rdap")
    transport = _find_module(results, "transport")
    accessibility = _find_module(results, "accessibility")
    crawler = _find_module(results, "crawler")
    redirect_hygiene = _find_module(results, "redirect & url")
    securitytxt = _find_module(results, "security.txt")
    html_quality = _find_module(results, "html quality")
    performance = _find_module(results, "performance")

    def _mean(modules: list[dict[str, Any] | None]) -> float | None:
        scores = [m["score"] for m in modules if m and m.get("score") is not None]
        return round(sum(scores) / len(scores), 1) if scores else None

    category_scores: dict[str, float | None] = {}
    category_scores["SEO"] = _mean([seo, content_quality, rich_results, favicon_pwa, i18n])
    category_scores["Security"] = _mean(
        [
            ssl_,
            headers,
            xss,
            dns_security,
            tech_fingerprint,
            sensitive_files,
            cors,
            privacy_consent,
            csp,
            sri,
            js_cve,
            cookies,
            api_surface,
            rdap,
            transport,
        ]
    )
    category_scores["Performance"] = float(performance["score"]) if performance else None
    category_scores["Accessibility"] = (
        float(accessibility["score"]) if accessibility else (_accessibility_score(seo) if seo else None)
    )
    category_scores["Crawlability"] = _mean([crawler, redirect_hygiene, securitytxt, html_quality])

    total_weight = sum(WEIGHTS[c] for c, s in category_scores.items() if s is not None)
    overall_score = (
        round(sum(WEIGHTS[c] * s for c, s in category_scores.items() if s is not None) / total_weight)
        if total_weight
        else 0
    )

    verdict, verdict_reasons = _indexability_verdict(seo)
    top_critical = _top_issues(results, statuses=("FAIL",), limit=5, backfill_warn=False)
    top_recommendations = _top_issues(results, statuses=("WARN",), limit=5, backfill_warn=False)

    payload = {
        "tool": "SiteProbe",
        "version": "1.0.0",
        "target_url": getattr(config, "display_url", config.target_url),
        "generated_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "overall_score": overall_score,
        "grade": _grade(overall_score),
        "weights": WEIGHTS,
        "category_scores": category_scores,
        "indexability": {"verdict": verdict, "reasons": verdict_reasons},
        "top_critical_issues": top_critical,
        "top_recommendations": top_recommendations,
        "modules": results,
    }
    return payload


def _indexability_verdict(seo: dict[str, Any] | None) -> tuple[str, list[str]]:
    """READY only if no blocking issue is found in the SEO module findings."""
    if seo is None:
        return "NOT READY", ["SEO module did not run."]
    reasons: list[str] = []
    for finding in seo.get("findings", []):
        check = finding.get("check", "").lower()
        status = finding.get("status", "")
        detail = finding.get("detail", "")
        if "robots.txt" in check and status == "FAIL":
            reasons.append(f"Blocked from Googlebot: {detail}")
        if "sitemap.xml" in check and status == "FAIL":
            reasons.append(f"XML sitemap invalid: {detail}")
        if "meta tags" in check and status == "FAIL":
            reasons.append(f"Critical meta tags missing: {detail}")
        if "mobile viewport" in check and status == "FAIL":
            reasons.append(f"Not mobile-friendly: {detail}")
        if "noindex" in check and status == "WARN":
            reasons.append(f"Page carries noindex/nofollow: {detail}")
        if "canonical" in detail.lower() and "missing canonical" in detail.lower() and status == "FAIL":
            reasons.append(f"Canonical problem: {detail}")
    if reasons:
        return "NOT READY", reasons
    return "READY", ["Crawlable: robots.txt allows indexing, sitemap valid, meta tags present, no noindex directive."]


def _top_issues(
    results: list[dict[str, Any]],
    statuses: tuple[str, ...],
    limit: int,
    backfill_warn: bool,
) -> list[dict[str, Any]]:
    primary: list[tuple[int, dict[str, Any]]] = []
    for res in results:
        module = _short_module(res.get("module", "?"))
        for finding in res.get("findings", []):
            if finding.get("status") in statuses:
                primary.append(
                    (
                        _severity_rank(finding),
                        {
                            "module": module,
                            "check": finding.get("check", ""),
                            "severity": finding.get("severity", ""),
                            "detail": finding.get("detail", ""),
                            "fix": finding.get("recommendation", ""),
                        },
                    )
                )
    primary.sort(key=lambda item: item[0])
    issues = [item for _, item in primary[:limit]]
    if backfill_warn and len(issues) < limit:
        for res in results:
            module = _short_module(res.get("module", "?"))
            for finding in res.get("findings", []):
                if len(issues) >= limit:
                    break
                if finding.get("status") == "WARN":
                    issues.append(
                        {
                            "module": module,
                            "check": finding.get("check", ""),
                            "severity": finding.get("severity", ""),
                            "detail": finding.get("detail", ""),
                            "fix": finding.get("recommendation", ""),
                        }
                    )
    return issues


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


# --------------------------------------------------------------------------
# Terminal output
# --------------------------------------------------------------------------


def _render_terminal(summary: dict[str, Any]) -> None:
    table = Table(title="SiteProbe Executive Audit Summary", show_header=True, header_style="bold bright_blue")
    table.add_column("Module", style="bold white")
    table.add_column("Status", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Key Finding", style="muted")
    for mod in summary["modules"]:
        findings = mod.get("findings") or []
        first = findings[0] if findings and isinstance(findings[0], dict) else {}
        key_finding = first.get("detail", "—")
        table.add_row(
            esc(str(mod.get("module", "?"))),
            status_badge(str(mod.get("status", "FAIL"))),
            f"{mod.get('score', 0)}/100",
            esc(str(key_finding)[:70]),
        )
    console.print()
    console.print(table)

    cat_table = Table(title="Category Scores (weighted)", show_header=True, header_style="bold bright_blue")
    cat_table.add_column("Category", style="bold white")
    cat_table.add_column("Weight", justify="center")
    cat_table.add_column("Score", justify="center")
    for cat, weight in WEIGHTS.items():
        score = summary["category_scores"][cat]
        cat_table.add_row(cat, f"{int(weight * 100)}%", f"{score}/100" if score is not None else "n/a")
    console.print(cat_table)

    score = summary["overall_score"]
    console.print(
        Panel(
            f"[bold]Overall Score:[/bold] [accent]{score}/100[/accent]   "
            f"[bold]Grade:[/bold] [accent]{summary['grade']}[/accent]",
            border_style="bright_blue",
            title="CEO Summary",
        )
    )

    critical = summary["top_critical_issues"]
    if critical:
        lines = "\n".join(
            f"[bold red]{i + 1}.[/bold red] [bold][{esc(issue['module'])}][/bold] {esc(issue['check'])} — {esc(issue['detail'])}"
            for i, issue in enumerate(critical)
        )
        console.print(Panel(lines, border_style="red", title="Top 5 Critical Issues (fix NOW)"))
    else:
        console.print(Panel("[success]No critical failures detected.[/success]", border_style="green", title="Top 5 Critical Issues"))

    recommendations = summary["top_recommendations"]
    if recommendations:
        lines = "\n".join(
            f"[bold yellow]{i + 1}.[/bold yellow] [bold][{esc(issue['module'])}][/bold] {esc(issue['check'])} — {esc(issue['fix'])}"
            for i, issue in enumerate(recommendations)
        )
        console.print(Panel(lines, border_style="yellow", title="Top 5 Recommendations (nice to have)"))
    else:
        console.print(Panel("[success]No additional recommendations.[/success]", border_style="green", title="Top 5 Recommendations"))

    verdict = summary["indexability"]
    color = "green" if verdict["verdict"] == "READY" else "red"
    reasons = "\n".join(f"• {esc(reason)}" for reason in verdict["reasons"])
    console.print(
        Panel(
            f"[bold {color}]{verdict['verdict']}[/bold {color}]\n{reasons}",
            border_style=color,
            title="Google Indexability Verdict",
        )
    )


# --------------------------------------------------------------------------
# Report generation entry point
# --------------------------------------------------------------------------


def generate_report(
    config: AuditConfig,
    results: list[dict[str, Any]],
) -> dict[str, Path]:
    """Render terminal summary and write HTML/JSON/PDF reports to reports/."""
    summary = _compute_summary(config, results)
    formats = set(config.report_formats)
    generated: dict[str, Path] = {}

    if "terminal" in formats:
        _render_terminal(summary)

    report_json = config.report_dir / "report.json"
    report_html = config.report_dir / "report.html"
    report_pdf = config.report_dir / "report.pdf"

    if "json" in formats:
        try:
            report_json.write_text(
                json.dumps(summary, indent=2, default=str), encoding="utf-8"
            )
            generated["json"] = report_json
        except OSError as exc:
            console.print(f"[warning]Could not write JSON report: {esc(exc)}[/warning]")

    html_doc: str | None = None
    if "html" in formats or "pdf" in formats:
        try:
            html_doc = _build_html(summary)
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            console.print(f"[warning]HTML report build failed ({esc(exc)}); skipping HTML/PDF.[/warning]")

    if "html" in formats and html_doc is not None:
        try:
            report_html.write_text(html_doc, encoding="utf-8")
            generated["html"] = report_html
        except OSError as exc:
            console.print(f"[warning]Could not write HTML report: {esc(exc)}[/warning]")

    if "pdf" in formats and html_doc is not None:
        if _try_weasyprint(html_doc, report_pdf):
            generated["pdf"] = report_pdf
        else:
            try:
                _write_minimal_pdf(_summary_text_lines(summary), report_pdf)
                generated["pdf"] = report_pdf
                console.print(
                    "[warning]WeasyPrint unavailable (missing system Pango libraries) — "
                    "used the built-in minimal PDF generator instead.[/warning]"
                )
            except OSError as exc:
                console.print(f"[warning]Could not write PDF report: {esc(exc)}[/warning]")

    return generated


# --------------------------------------------------------------------------
# JSON helpers / HTML report
# --------------------------------------------------------------------------


def _try_weasyprint(html_doc: str, path: Path) -> bool:
    try:
        from weasyprint import HTML

        HTML(string=html_doc, base_url=str(path.parent)).write_pdf(str(path))
        return True
    except Exception:  # noqa: BLE001 — audit modules must never crash
        return False


def _badge_class(status: str) -> str:
    return status.lower() if status.lower() in ("pass", "warn", "fail", "info") else "info"


def _build_html(summary: dict[str, Any]) -> str:
    target = html.escape(summary["target_url"])
    generated = html.escape(summary["generated_at_utc"])
    score = summary["overall_score"]
    grade = html.escape(summary["grade"])
    verdict = summary["indexability"]
    verdict_ready = verdict["verdict"] == "READY"
    verdict_class = "verdict-ready" if verdict_ready else "verdict-not-ready"

    category_rows = "".join(
        f"<div class='cat-row'><span class='cat-name'>{html.escape(cat)} ({int(WEIGHTS[cat] * 100)}%)</span>"
        f"<div class='bar'><div style='width:{cat_score if (cat_score := s) is not None else 0}%'></div></div>"
        f"<span class='cat-score'>{s if s is not None else 'n/a'}</span></div>"
        for cat, s in summary["category_scores"].items()
    )

    critical_items = "".join(
        f"<li><span class='tag tag-fail'>{html.escape(i['module'])}</span> "
        f"<strong>{html.escape(i['check'])}</strong> — {html.escape(i['detail'])}"
        f"<div class='fix'>Fix: {html.escape(i['fix'])}</div></li>"
        for i in summary["top_critical_issues"]
    ) or "<li class='muted'>No critical failures detected.</li>"

    recommendation_items = "".join(
        f"<li><span class='tag tag-warn'>{html.escape(i['module'])}</span> "
        f"<strong>{html.escape(i['check'])}</strong> — {html.escape(i['fix'])}</li>"
        for i in summary["top_recommendations"]
    ) or "<li class='muted'>No additional recommendations.</li>"

    verdict_reasons = "".join(f"<li>{html.escape(reason)}</li>" for reason in verdict["reasons"])

    module_sections = []
    for mod in summary["modules"]:
        has_severity = any("severity" in f for f in mod.get("findings", []))
        head_extra = "<th>Severity</th>" if has_severity else ""
        findings_rows = "".join(
            "<tr>"
            f"<td>{html.escape(f['check'])}</td>"
            f"<td><span class='badge badge-{_badge_class(f['status'])}'>{html.escape(f['status'])}</span></td>"
            + (f"<td>{html.escape(str(f.get('severity', '—')))}</td>" if has_severity else "")
            + f"<td>{html.escape(f['detail'])}</td>"
            f"<td>{html.escape(f['recommendation'])}</td>"
            "</tr>"
            for f in mod.get("findings", [])
        )
        module_sections.append(
            f"<section class='module'><h2>{html.escape(mod['module'])} "
            f"<span class='module-score'>{mod['score']}/100 · {html.escape(mod['status'])}</span></h2>"
            f"<table><thead><tr><th>Check</th><th>Status</th>{head_extra}<th>Detail</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{findings_rows}</tbody></table></section>"
        )

    chart_labels = ", ".join(json.dumps(_short_module(m["module"])) for m in summary["modules"])
    chart_data = ", ".join(str(m["score"]) for m in summary["modules"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SiteProbe Audit Report — {target}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
  :root {{ --ink:#0f172a; --muted:#64748b; --accent:#0ea5e9; --ok:#16a34a; --warn:#d97706; --fail:#dc2626; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: 'Inter', system-ui, -apple-system, sans-serif; background:#f1f5f9; color:var(--ink); }}
  header {{ background: linear-gradient(135deg,#0f172a,#1e293b); color:#f8fafc; padding:2.5rem 2rem; }}
  header .brand {{ color:var(--accent); font-weight:800; letter-spacing:.18em; font-size:.8rem; text-transform:uppercase; }}
  header h1 {{ margin:.4rem 0 .2rem; font-size:2rem; }}
  header .target {{ font-size:1.05rem; color:#cbd5e1; word-break:break-all; }}
  header .date {{ color:#94a3b8; font-size:.85rem; margin-top:.35rem; }}
  main {{ max-width:1080px; margin:0 auto; padding:1.5rem; }}
  .card {{ background:#fff; border-radius:12px; padding:1.5rem; margin-bottom:1.25rem; box-shadow:0 1px 3px rgba(15,23,42,.08); }}
  .summary-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:1.25rem; }}
  @media (max-width: 800px) {{ .summary-grid {{ grid-template-columns:1fr; }} }}
  .score-card {{ display:flex; align-items:center; gap:1.5rem; }}
  .circle {{ width:130px; height:130px; border-radius:50%; border:10px solid var(--accent); display:flex; flex-direction:column; align-items:center; justify-content:center; }}
  .circle .num {{ font-size:2.2rem; font-weight:800; }}
  .circle .of {{ font-size:.75rem; color:var(--muted); }}
  .grade {{ font-size:1.4rem; font-weight:800; }}
  h2 {{ margin-top:0; }}
  h3 {{ margin:0 0 .5rem; font-size:1rem; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }}
  .verdict-card {{ display:flex; flex-direction:column; justify-content:center; }}
  .verdict {{ font-size:1.6rem; font-weight:800; letter-spacing:.05em; }}
  .verdict-ready .verdict {{ color:var(--ok); }}
  .verdict-not-ready .verdict {{ color:var(--fail); }}
  .cat-row {{ display:flex; align-items:center; gap:.75rem; margin:.6rem 0; }}
  .cat-name {{ width:170px; font-size:.9rem; }}
  .bar {{ flex:1; background:#e2e8f0; border-radius:7px; height:14px; overflow:hidden; }}
  .bar > div {{ height:100%; background:linear-gradient(90deg,#0ea5e9,#38bdf8); }}
  .cat-score {{ width:48px; text-align:right; font-weight:700; }}
  .two-col {{ display:grid; grid-template-columns:1fr 1fr; gap:1.25rem; }}
  @media (max-width: 800px) {{ .two-col {{ grid-template-columns:1fr; }} }}
  ol {{ padding-left:1.2rem; }}
  li {{ margin:.5rem 0; font-size:.92rem; }}
  .fix {{ color:var(--muted); font-size:.83rem; margin-top:.15rem; }}
  .tag {{ display:inline-block; padding:.05rem .45rem; border-radius:4px; font-size:.72rem; font-weight:700; margin-right:.35rem; }}
  .tag-fail {{ background:#fee2e2; color:#b91c1c; }}
  .tag-warn {{ background:#fef3c7; color:#b45309; }}
  .muted {{ color:var(--muted); }}
  .module h2 {{ font-size:1.15rem; }}
  .module-score {{ color:var(--muted); font-size:.85rem; font-weight:600; margin-left:.5rem; }}
  table {{ width:100%; border-collapse:collapse; font-size:.86rem; margin-top:.5rem; }}
  th, td {{ text-align:left; padding:.5rem .6rem; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
  th {{ background:#f8fafc; font-size:.78rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }}
  .badge {{ display:inline-block; padding:.1rem .5rem; border-radius:999px; font-size:.72rem; font-weight:800; }}
  .badge-pass {{ background:#dcfce7; color:#15803d; }}
  .badge-warn {{ background:#fef3c7; color:#b45309; }}
  .badge-fail {{ background:#fee2e2; color:#b91c1c; }}
  .badge-info {{ background:#dbeafe; color:#1d4ed8; }}
  footer {{ text-align:center; color:var(--muted); font-size:.8rem; padding:1.5rem; }}
  canvas {{ max-height:220px; }}
</style>
</head>
<body>
<header>
  <div class="brand">SiteProbe</div>
  <h1>Website Audit Report</h1>
  <div class="target">{target}</div>
  <div class="date">Generated {generated}</div>
</header>
<main>
  <section class="summary-grid">
    <div class="card score-card">
      <div class="circle"><div class="num">{score}</div><div class="of">/ 100</div></div>
      <div><h3>Overall Score</h3><div class="grade">Grade {grade}</div>
        <div class="muted">Weighted: SEO 25% · Security 35% · Performance 20% · Accessibility 10% · Crawlability 10%</div>
      </div>
    </div>
    <div class="card verdict-card {verdict_class}">
      <h3>Google Indexability</h3>
      <div class="verdict">{html.escape(verdict['verdict'])}</div>
      <ul>{verdict_reasons}</ul>
    </div>
  </section>

  <section class="card">
    <h2>Category Scores</h2>
    {category_rows}
    <div style="margin-top:1rem"><canvas id="moduleChart"></canvas></div>
  </section>

  <div class="two-col">
    <section class="card"><h2>Top 5 Critical Issues</h2><ol>{critical_items}</ol></section>
    <section class="card"><h2>Top 5 Recommendations</h2><ol>{recommendation_items}</ol></section>
  </div>

  {''.join(module_sections)}
</main>
<footer>Generated by SiteProbe v1.0.0 — Modular Website Audit CLI · {target}</footer>
<script>
  const ctx = document.getElementById('moduleChart');
  if (ctx && window.Chart) {{
    new Chart(ctx, {{
      type: 'bar',
      data: {{
        labels: [{chart_labels}],
        datasets: [{{ label: 'Module score', data: [{chart_data}], backgroundColor: '#0ea5e9' }}]
      }},
      options: {{ scales: {{ y: {{ beginAtZero: true, max: 100 }} }}, plugins: {{ legend: {{ display: false }} }} }}
    }});
  }}
</script>
</body>
</html>"""


# --------------------------------------------------------------------------
# Minimal dependency-free PDF fallback
# --------------------------------------------------------------------------


def _summary_text_lines(summary: dict[str, Any]) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    lines.append(("title", "SiteProbe — Website Audit Report"))
    lines.append(("body", f"Target: {summary['target_url']}"))
    lines.append(("body", f"Generated: {summary['generated_at_utc']}"))
    lines.append(("blank", ""))
    lines.append(("h2", "Executive Summary"))
    lines.append(("body", f"Overall score: {summary['overall_score']}/100   Grade: {summary['grade']}"))
    verdict = summary["indexability"]
    lines.append(("body", f"Google indexability: {verdict['verdict']}"))
    for reason in verdict["reasons"]:
        lines.append(("bullet", reason))
    lines.append(("blank", ""))
    lines.append(("h2", "Category Scores (weighted)"))
    for cat, s in summary["category_scores"].items():
        lines.append(("body", f"{cat} ({int(WEIGHTS[cat] * 100)}%): {s if s is not None else 'n/a'}/100"))
    lines.append(("blank", ""))
    lines.append(("h2", "Top 5 Critical Issues (fix NOW)"))
    if summary["top_critical_issues"]:
        for i, issue in enumerate(summary["top_critical_issues"], start=1):
            lines.append(("body", f"{i}. [{issue['module']}] {issue['check']} — {issue['detail']}"))
            lines.append(("body", f"   Fix: {issue['fix']}"))
    else:
        lines.append(("body", "No critical failures detected."))
    lines.append(("blank", ""))
    lines.append(("h2", "Top 5 Recommendations (nice to have)"))
    if summary["top_recommendations"]:
        for i, issue in enumerate(summary["top_recommendations"], start=1):
            lines.append(("body", f"{i}. [{issue['module']}] {issue['check']} — {issue['fix']}"))
    else:
        lines.append(("body", "No additional recommendations."))
    for mod in summary["modules"]:
        lines.append(("blank", ""))
        lines.append(("h2", f"{mod['module']} — {mod['score']}/100 ({mod['status']})"))
        for finding in mod.get("findings", []):
            lines.append(("body", f"[{finding['status']}] {finding['check']}: {finding['detail']}"))
            fix = finding.get("recommendation", "")
            if fix and fix != "None.":
                lines.append(("body", f"    Fix: {fix}"))
    lines.append(("blank", ""))
    lines.append(("body", "Generated by SiteProbe v1.0.0 — Modular Website Audit CLI"))
    return lines


def _pdf_escape(text: str) -> str:
    replacements = {
        "—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
        "…": "...", "≤": "<=", "≥": ">=", "•": "*", " ": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    ascii_text = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _write_minimal_pdf(lines: list[tuple[str, str]], path: Path) -> None:
    """Dependency-free fallback that writes a valid multi-page PDF (Helvetica)."""
    page_w, page_h, margin = 612, 792, 50
    style_map = {
        "title": ("F2", 17, 22),
        "h2": ("F2", 12, 17),
        "body": ("F1", 9, 13),
        "bullet": ("F1", 9, 13),
        "blank": ("F1", 6, 8),
    }

    # Layout into pages: list of (font, size, x, y, text)
    pages: list[list[tuple[str, int, int, int, str]]] = []
    current: list[tuple[str, int, int, int, str]] = []
    y = page_h - margin
    for style, text in lines:
        font, size, leading = style_map.get(style, style_map["body"])
        if style == "blank":
            y -= size + 4
            continue
        width_chars = max(20, int((page_w - 2 * margin) / (size * 0.52)))
        prefix = "• " if style == "bullet" else ("    " if text.startswith("    ") else "")
        wrapped = textwrap.wrap(text.strip(), width_chars - len(prefix)) or [""]
        for idx, chunk in enumerate(wrapped):
            if y < margin + 14:
                pages.append(current)
                current = []
                y = page_h - margin
            line_text = (prefix if idx == 0 else " " * len(prefix)) + chunk
            current.append((font, size, margin, int(y), line_text))
            y -= leading
        y -= 3
    if current or not pages:
        pages.append(current)

    objects: list[bytes] = [b""] * (4 + len(pages) * 2)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{5 + i * 2} 0 R" for i in range(len(pages)))
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("latin-1")
    objects[2] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"

    for i, page in enumerate(pages):
        page_id = 5 + i * 2
        content_id = page_id + 1
        stream_lines = []
        for font, size, x, y_pos, text in page:
            stream_lines.append(f"BT /{font} {size} Tf {x} {y_pos} Td ({_pdf_escape(text)}) Tj ET")
        stream = "\n".join(stream_lines).encode("latin-1", "replace")
        objects[page_id - 1] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("latin-1")
        objects[content_id - 1] = (
            b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj_id, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{obj_id} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_pos = len(out)
    size = len(objects) + 1
    out += f"xref\n0 {size}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode("ascii")
    out += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    path.write_bytes(bytes(out))
