"""Full SEO & Google indexability audit module."""

import json
import logging
import os
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import quote_plus, urljoin

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

PAGESPEED_API = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Run all 12 SEO & Google indexability checks against the target URL."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("SEO check failed to fetch %s: %s", url, timed.error)
        return {
            "module": "SEO & Indexability",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Page Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": {},
        }

    resp = timed.response
    soup = BeautifulSoup(resp.text, "lxml")

    # 1. robots.txt — exists, allows Googlebot, no accidental Disallow: /
    robots_url = urljoin(url, "/robots.txt")
    robots_resp = await http.get(robots_url)
    robots_text = ""
    sitemap_in_robots = False
    if robots_resp.response is not None and robots_resp.response.status_code == 200:
        robots_text = robots_resp.response.text
        sitemap_in_robots = bool(re.search(r"(?im)^sitemap:\s*\S+", robots_text))
        blocks_all = _robots_blocks_googlebot(robots_text)
        metrics["has_robots_txt"] = True
        metrics["robots_blocks_googlebot"] = blocks_all
        if blocks_all:
            findings.append(
                {
                    "check": "1. robots.txt",
                    "status": "FAIL",
                    "detail": "robots.txt exists but blocks Googlebot or all crawlers (Disallow: /).",
                    "recommendation": "Remove 'Disallow: /' under User-agent: * or Googlebot.",
                }
            )
        else:
            findings.append(
                {
                    "check": "1. robots.txt",
                    "status": "PASS",
                    "detail": "robots.txt found and allows Googlebot.",
                    "recommendation": "None.",
                }
            )
    else:
        metrics["has_robots_txt"] = False
        findings.append(
            {
                "check": "1. robots.txt",
                "status": "WARN",
                "detail": "robots.txt not found at site root.",
                "recommendation": "Create /robots.txt allowing Googlebot and referencing your sitemap.",
            }
        )

    # 2. sitemap.xml — exists, valid XML, submitted in robots.txt
    sitemap_url = urljoin(url, "/sitemap.xml")
    sitemap_resp = await http.get(sitemap_url)
    if sitemap_resp.response is not None and sitemap_resp.response.status_code == 200:
        try:
            sitemap_text = sitemap_resp.response.text
            if len(sitemap_text) > 2_000_000:  # guard against entity-amplification
                raise ET.ParseError("sitemap.xml exceeds 2 MB limit")
            root = ET.fromstring(sitemap_text)
            tag_name = root.tag.split("}")[-1].lower()
            valid_root = tag_name in ("urlset", "sitemapindex")
            metrics["has_sitemap_xml"] = True
            metrics["sitemap_valid_xml"] = valid_root
            if valid_root and sitemap_in_robots:
                findings.append(
                    {
                        "check": "2. sitemap.xml",
                        "status": "PASS",
                        "detail": f"Valid XML ({tag_name}) and referenced in robots.txt.",
                        "recommendation": "None.",
                    }
                )
            elif valid_root:
                findings.append(
                    {
                        "check": "2. sitemap.xml",
                        "status": "WARN",
                        "detail": f"Valid XML ({tag_name}), but not declared in robots.txt.",
                        "recommendation": f"Add 'Sitemap: {sitemap_url}' to robots.txt and submit in Search Console.",
                    }
                )
            else:
                findings.append(
                    {
                        "check": "2. sitemap.xml",
                        "status": "FAIL",
                        "detail": f"Unexpected root XML element <{tag_name}>.",
                        "recommendation": "Use standard <urlset> or <sitemapindex> root element.",
                    }
                )
        except ET.ParseError as exc:
            metrics["has_sitemap_xml"] = True
            metrics["sitemap_valid_xml"] = False
            findings.append(
                {
                    "check": "2. sitemap.xml",
                    "status": "FAIL",
                    "detail": f"sitemap.xml is not valid XML: {exc}",
                    "recommendation": "Fix XML syntax errors in /sitemap.xml.",
                }
            )
    else:
        metrics["has_sitemap_xml"] = False
        findings.append(
            {
                "check": "2. sitemap.xml",
                "status": "WARN",
                "detail": "sitemap.xml not found.",
                "recommendation": "Generate and publish an XML sitemap at /sitemap.xml.",
            }
        )

    # 3. Meta tags — title (50-60), description (150-160), canonical
    title_tag = soup.find("title")
    title_text = title_tag.get_text(strip=True) if title_tag else ""
    meta_desc = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "description"})
    desc_text = (meta_desc.get("content") or "").strip() if meta_desc else ""
    canonical = soup.find(
        "link",
        rel=lambda v: v and "canonical" in [x.lower() for x in (v if isinstance(v, list) else [v])],
    )
    canonical_href = (canonical.get("href") or "").strip() if canonical else ""

    metrics["title_length"] = len(title_text)
    metrics["meta_description_length"] = len(desc_text)
    metrics["canonical"] = canonical_href

    meta_issues: list[str] = []
    if not title_text:
        meta_issues.append("missing <title>")
    elif not (50 <= len(title_text) <= 60):
        meta_issues.append(f"title {len(title_text)} chars (target 50-60)")
    if not desc_text:
        meta_issues.append("missing meta description")
    elif not (150 <= len(desc_text) <= 160):
        meta_issues.append(f"description {len(desc_text)} chars (target 150-160)")
    if not canonical_href:
        meta_issues.append("missing canonical tag")

    if not meta_issues:
        findings.append(
            {
                "check": "3. Meta Tags & Canonical",
                "status": "PASS",
                "detail": f"Title ({len(title_text)}c), Description ({len(desc_text)}c), and Canonical present.",
                "recommendation": "None.",
            }
        )
    elif not title_text or not desc_text:
        findings.append(
            {
                "check": "3. Meta Tags & Canonical",
                "status": "FAIL",
                "detail": "; ".join(meta_issues),
                "recommendation": "Add title (50-60 chars), meta description (150-160 chars), and canonical link.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. Meta Tags & Canonical",
                "status": "WARN",
                "detail": "; ".join(meta_issues),
                "recommendation": "Tune title to 50-60 chars, description to 150-160 chars, and set canonical.",
            }
        )

    # 4. Open Graph tags — og:title, og:description, og:image, og:url
    og_required = ["og:title", "og:description", "og:image", "og:url"]
    og_missing = [
        prop
        for prop in og_required
        if not soup.find("meta", attrs={"property": prop})
    ]
    metrics["og_missing"] = og_missing
    if not og_missing:
        findings.append(
            {
                "check": "4. Open Graph Tags",
                "status": "PASS",
                "detail": "All core Open Graph tags (title, description, image, url) present.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. Open Graph Tags",
                "status": "WARN",
                "detail": f"Missing Open Graph tags: {', '.join(og_missing)}.",
                "recommendation": "Add missing og:* meta tags for rich social sharing.",
            }
        )

    # 5. Heading structure — single H1, logical H2-H6 hierarchy
    h1_count = len(soup.find_all("h1"))
    levels = [int(h.name[1]) for h in soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6"])]
    skipped = any(levels[i] - levels[i - 1] > 1 for i in range(1, len(levels)))
    metrics["h1_count"] = h1_count
    metrics["heading_hierarchy_skipped"] = skipped

    if h1_count == 1 and not skipped:
        findings.append(
            {
                "check": "5. Heading Structure",
                "status": "PASS",
                "detail": f"Single H1 and logical H2-H6 hierarchy ({len(levels)} headings).",
                "recommendation": "None.",
            }
        )
    elif h1_count == 0:
        findings.append(
            {
                "check": "5. Heading Structure",
                "status": "FAIL",
                "detail": "No <h1> tag found on page.",
                "recommendation": "Add exactly one <h1> tag and maintain sequential H2-H6 levels.",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Heading Structure",
                "status": "WARN",
                "detail": f"H1 count={h1_count}, skipped_levels={skipped}.",
                "recommendation": "Use a single <h1> and avoid skipping heading levels.",
            }
        )

    # 6. Image alt tags — count missing alts
    images = soup.find_all("img")
    missing_alt = sum(1 for img in images if not (img.get("alt") or "").strip())
    metrics["total_images"] = len(images)
    metrics["images_missing_alt"] = missing_alt
    if not images or missing_alt == 0:
        findings.append(
            {
                "check": "6. Image Alt Tags",
                "status": "PASS",
                "detail": f"All {len(images)} image(s) have alt attributes." if images else "No <img> tags found.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "6. Image Alt Tags",
                "status": "WARN",
                "detail": f"{missing_alt}/{len(images)} images missing alt text.",
                "recommendation": "Add descriptive alt attributes to all <img> elements.",
            }
        )

    # 7. Structured data — JSON-LD & Google Rich Results basic validation
    ld_scripts = soup.find_all("script", attrs={"type": "application/ld+json"})
    metrics["json_ld_count"] = len(ld_scripts)
    if not ld_scripts:
        findings.append(
            {
                "check": "7. Structured Data (JSON-LD)",
                "status": "WARN",
                "detail": "No JSON-LD structured data detected.",
                "recommendation": "Add schema.org JSON-LD markup for Google Rich Results.",
            }
        )
    else:
        ld_errors: list[str] = []
        for idx, script in enumerate(ld_scripts, start=1):
            try:
                data = json.loads(script.string or "")
                items = data if isinstance(data, list) else [data]
                for item in items:
                    if not isinstance(item, dict) or "@context" not in item or "@type" not in item:
                        ld_errors.append(f"block #{idx} missing @context or @type")
            except json.JSONDecodeError as exc:
                ld_errors.append(f"block #{idx} invalid JSON ({exc.msg})")
        if ld_errors:
            findings.append(
                {
                    "check": "7. Structured Data (JSON-LD)",
                    "status": "FAIL",
                    "detail": f"JSON-LD errors: {'; '.join(ld_errors)}",
                    "recommendation": "Fix JSON-LD syntax and include @context and @type.",
                }
            )
        else:
            findings.append(
                {
                    "check": "7. Structured Data (JSON-LD)",
                    "status": "PASS",
                    "detail": f"{len(ld_scripts)} valid JSON-LD block(s) with @context and @type.",
                    "recommendation": "None.",
                }
            )

    # 8. Mobile viewport meta tag
    viewport = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "viewport"})
    vp_content = (viewport.get("content") or "").lower() if viewport else ""
    if viewport and "width=device-width" in vp_content:
        findings.append(
            {
                "check": "8. Mobile Viewport",
                "status": "PASS",
                "detail": f"Valid viewport meta tag: {vp_content}",
                "recommendation": "None.",
            }
        )
    elif viewport:
        findings.append(
            {
                "check": "8. Mobile Viewport",
                "status": "WARN",
                "detail": f"Viewport tag present but missing 'width=device-width': {vp_content}",
                "recommendation": "Set content='width=device-width, initial-scale=1'.",
            }
        )
    else:
        findings.append(
            {
                "check": "8. Mobile Viewport",
                "status": "FAIL",
                "detail": "Missing <meta name='viewport'> tag.",
                "recommendation": "Add <meta name='viewport' content='width=device-width, initial-scale=1'>.",
            }
        )

    # 9. Hreflang tags (multilingual)
    hreflangs = soup.find_all("link", rel=lambda v: v and "alternate" in [x.lower() for x in (v if isinstance(v, list) else [v])], hreflang=True)
    metrics["hreflang_count"] = len(hreflangs)
    if hreflangs:
        langs = ", ".join(h.get("hreflang", "") for h in hreflangs[:5])
        findings.append(
            {
                "check": "9. Hreflang Tags",
                "status": "PASS",
                "detail": f"Found {len(hreflangs)} hreflang tag(s) ({langs}).",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "9. Hreflang Tags",
                "status": "INFO",
                "detail": "No hreflang tags found (single-language or not configured).",
                "recommendation": "Add hreflang alternate links if serving multiple languages/regions.",
            }
        )

    # 10. noindex / nofollow detection
    robots_meta = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "robots"})
    robots_content = (robots_meta.get("content") or "").lower() if robots_meta else ""
    x_robots = resp.headers.get("x-robots-tag", "").lower()
    combined_robots = f"{robots_content} {x_robots}"
    has_noindex = "noindex" in combined_robots
    has_nofollow = "nofollow" in combined_robots
    if has_noindex or has_nofollow:
        findings.append(
            {
                "check": "10. noindex / nofollow",
                "status": "WARN",
                "detail": f"Detected directives: noindex={has_noindex}, nofollow={has_nofollow}.",
                "recommendation": "Remove noindex/nofollow if this page should be indexed.",
            }
        )
    else:
        findings.append(
            {
                "check": "10. noindex / nofollow",
                "status": "PASS",
                "detail": "No noindex or nofollow directives found.",
                "recommendation": "None.",
            }
        )

    # 11 & 12. PageSpeed Insights API (Lighthouse score + Core Web Vitals)
    if getattr(config, "skip_external", False):
        _append_psi_unavailable(
            findings,
            "Skipped external PageSpeed Insights call (--skip-external).",
        )
        psi_key = None
        psi_resp = None
    else:
        psi_key = config.psi_api_key or os.environ.get("GOOGLE_PSI_KEY")
        psi_url = f"{PAGESPEED_API}?url={quote_plus(url)}&strategy=mobile"
        if psi_key:
            psi_url += f"&key={quote_plus(psi_key)}"
        psi_resp = await http.get(psi_url)
    if psi_resp is not None and psi_resp.response is not None and psi_resp.response.status_code == 200:
        try:
            psi_data = psi_resp.response.json()
            lighthouse = psi_data.get("lighthouseResult", {})
            perf_score = lighthouse.get("categories", {}).get("performance", {}).get("score")
            audits = lighthouse.get("audits", {})

            if perf_score is not None:
                lh_pct = round(perf_score * 100)
                metrics["lighthouse_performance"] = lh_pct
                lh_status = "PASS" if lh_pct >= 90 else ("WARN" if lh_pct >= 50 else "FAIL")
                findings.append(
                    {
                        "check": "11. Lighthouse Speed",
                        "status": lh_status,
                        "detail": f"Google PageSpeed mobile score: {lh_pct}/100.",
                        "recommendation": "None." if lh_pct >= 90 else "Optimize images, JS, and server response time.",
                    }
                )
            else:
                findings.append(
                    {
                        "check": "11. Lighthouse Speed",
                        "status": "WARN",
                        "detail": "PageSpeed API returned no performance score.",
                        "recommendation": "Run Lighthouse manually in Chrome DevTools.",
                    }
                )

            lcp = audits.get("largest-contentful-paint", {}).get("displayValue", "N/A")
            cls_val = audits.get("cumulative-layout-shift", {}).get("displayValue", "N/A")
            fid = audits.get("max-potential-fid", {}).get("displayValue", "N/A")
            metrics["cwv"] = {"LCP": lcp, "CLS": cls_val, "FID": fid}
            findings.append(
                {
                    "check": "12. Core Web Vitals",
                    "status": "PASS",
                    "detail": f"LCP: {lcp} | CLS: {cls_val} | FID: {fid}",
                    "recommendation": "Target LCP <= 2.5s, CLS <= 0.1, FID <= 100ms.",
                }
            )
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            logger.debug("PageSpeed parse error: %s", exc)
            _append_psi_unavailable(findings, "Failed to parse PageSpeed API response.")
    elif not getattr(config, "skip_external", False):
        _append_psi_unavailable(
            findings,
            "PageSpeed Insights API unreachable or rate-limited in current environment.",
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "SEO & Indexability",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


def _robots_blocks_googlebot(robots_text: str) -> bool:
    """Check if robots.txt disallows '/' for '*' or 'Googlebot'.

    robots.txt semantics: a group is one or more consecutive User-agent lines
    followed by rule lines. A new User-agent line after rules closes the group.
    """
    groups: list[tuple[list[str], list[str]]] = []
    current_agents: list[str] = []
    current_disallows: list[str] = []
    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key = key.lower()
        if key == "user-agent":
            if current_disallows:
                groups.append((current_agents, current_disallows))
                current_agents, current_disallows = [], []
            current_agents.append(val.lower())
        elif key == "disallow" and current_agents:
            current_disallows.append(val)
    if current_agents:
        groups.append((current_agents, current_disallows))
    for agents, disallows in groups:
        if any(agent in ("*", "googlebot") for agent in agents) and any(
            rule.strip() == "/" for rule in disallows
        ):
            return True
    return False


def _append_psi_unavailable(findings: list[dict[str, str]], reason: str) -> None:
    findings.append(
        {
            "check": "11. Lighthouse Speed",
            "status": "WARN",
            "detail": reason,
            "recommendation": "Run PageSpeed Insights online or via Lighthouse CLI.",
        }
    )
    findings.append(
        {
            "check": "12. Core Web Vitals",
            "status": "WARN",
            "detail": reason,
            "recommendation": "Measure LCP, CLS, and FID/INP in Google Search Console.",
        }
    )


def _calculate_score(findings: list[dict[str, str]]) -> int:
    scored = [f for f in findings if f["status"] != "INFO"]
    if not scored:
        return 100
    points = 0.0
    for f in scored:
        if f["status"] == "PASS":
            points += 1.0
        elif f["status"] == "WARN":
            points += 0.5
    return round((points / len(scored)) * 100)
