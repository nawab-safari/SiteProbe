"""Async web crawler and broken link checker module."""

import asyncio
import hashlib
import logging
import re
import xml.etree.ElementTree as ET
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

ASSET_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico",
    ".css", ".js", ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf",
    ".mp4", ".webm", ".mp3", ".avi",
)
SOCIAL_DOMAIN_RE = re.compile(
    r"^https?://(www\.)?(x\.com|twitter\.com|facebook\.com|instagram\.com|"
    r"linkedin\.com|youtube\.com|tiktok\.com|pinterest\.com|youtu\.be)(/|$)",
    re.IGNORECASE,
)
MAX_EXTERNAL_CHECKS = 25
MAX_SOCIAL_CHECKS = 15
MAX_ASSET_CHECKS = 40
MAX_CRAWL_DEPTH = 3
IMAGE_SIZE_LIMIT = 200 * 1024   # 200 KB
SCRIPT_SIZE_LIMIT = 100 * 1024  # 100 KB
REDIRECT_HOP_LIMIT = 3


def _normalize(url: str) -> str:
    return url.split("#")[0].strip()


def _is_same_domain(url: str, base_netloc: str) -> bool:
    return urlparse(url).netloc.lower() == base_netloc.lower()


def _is_asset_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(ASSET_EXTENSIONS)


def _parse_robots(robots_text: str) -> list[tuple[str, bool]]:
    """Return (path_rule, is_allow) pairs applicable to User-agent: * and SiteProbe.

    robots.txt semantics: a group is one or more consecutive User-agent lines
    followed by rule lines; a new User-agent line after rules closes the group.
    A rule applies if ANY agent in its group matches ('*' or 'siteprobe').
    """
    groups: list[tuple[list[str], list[tuple[str, bool]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, bool]] = []

    def _flush_group() -> None:
        nonlocal current_agents, current_rules
        if current_agents:
            groups.append((current_agents, current_rules))
        current_agents, current_rules = [], []

    for raw in robots_text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            if current_rules:
                _flush_group()
            current_agents.append(value.lower())
        elif key in ("disallow", "allow") and value and current_agents:
            current_rules.append((value, key == "allow"))
    _flush_group()

    rules: list[tuple[str, bool]] = []
    for agents, group_rules in groups:
        if any(a == "*" or a == "siteprobe" for a in agents):
            rules.extend(group_rules)
    return rules


def _robots_allows(url: str, rules: list[tuple[str, bool]]) -> bool:
    """Longest-match Allow/Disallow evaluation for path prefixes ('*' supported)."""
    path = urlparse(url).path or "/"
    best_len = -1
    allowed = True
    for rule, is_allow in rules:
        pattern = rule.rstrip("*")
        if path.startswith(pattern) and len(pattern) > best_len:
            best_len = len(pattern)
            allowed = is_allow
    return allowed


MAX_SITEMAP_BYTES = 2_000_000  # guard against entity-amplification / memory pressure


def _extract_sitemap_urls(sitemap_text: str) -> list[str]:
    urls: list[str] = []
    if len(sitemap_text) > MAX_SITEMAP_BYTES:
        return urls
    try:
        root = ET.fromstring(sitemap_text)
    except ET.ParseError:
        return urls
    for loc in root.iter():
        if loc.tag.split("}")[-1].lower() == "loc" and loc.text:
            urls.append(loc.text.strip())
    return urls


async def _follow_redirect_chain(
    http: HttpClient,
    url: str,
    max_hops: int = 10,
) -> tuple[Any, list[tuple[str, int | None]], bool, float]:
    """Manually follow redirects; return (final_response, chain, loop_detected, total_ms)."""
    chain: list[tuple[str, int | None]] = []
    current = _normalize(url)
    seen: set[str] = set()
    final_resp = None
    total_ms = 0.0
    for _ in range(max_hops + 1):
        if current in seen:
            return final_resp, chain, True, total_ms
        seen.add(current)
        res = await http.get(current, follow_redirects=False)
        total_ms += res.elapsed_ms
        resp = res.response
        if resp is None:
            chain.append((current, None))
            return None, chain, False, total_ms
        final_resp = resp
        chain.append((current, resp.status_code))
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location", "").strip()
            if not location:
                return final_resp, chain, False, total_ms
            current = _normalize(urljoin(current, location))
            continue
        return final_resp, chain, False, total_ms
    return final_resp, chain, False, total_ms


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Crawl internal pages (async BFS) and audit links, assets, and structure."""
    start_url = _normalize(config.target_url)
    base_netloc = urlparse(start_url).netloc.lower()
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    broken_links: list[dict[str, Any]] = []
    crawl_map: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    internal_links_seen: set[str] = {start_url}
    external_links: set[str] = set()
    social_links: set[str] = set()
    duplicate_hashes: dict[str, list[str]] = {}
    link_sources: dict[str, str] = {}
    redirect_issues: list[dict[str, Any]] = []
    robots_skipped = 0

    # Robots.txt rules (unless --ignore-robots)
    robots_rules: list[tuple[str, bool]] = []
    robots_resp = await http.get(urljoin(start_url, "/robots.txt"))
    if robots_resp.response is not None and robots_resp.response.status_code == 200:
        robots_rules = _parse_robots(robots_resp.response.text)
    respect_robots = not getattr(config, "ignore_robots", False)

    while queue and len(visited) < config.max_crawl_pages:
        batch: list[tuple[str, int]] = []
        while queue and len(visited) + len(batch) < config.max_crawl_pages:
            candidate, depth = queue.popleft()
            candidate = _normalize(candidate)
            if candidate and candidate not in visited and all(candidate != b[0] for b in batch):
                if respect_robots and robots_rules and not _robots_allows(candidate, robots_rules):
                    robots_skipped += 1
                    continue
                batch.append((candidate, depth))

        if not batch:
            break

        for u, _ in batch:
            visited.add(u)

        chain_results = await asyncio.gather(
            *(_follow_redirect_chain(http, u) for u, _ in batch),
            return_exceptions=True,
        )

        for (page_url, depth), chain_res in zip(batch, chain_results):
            if isinstance(chain_res, Exception):
                broken_links.append(
                    {"url": page_url, "type": "internal", "status": "ERROR", "source": page_url, "detail": str(chain_res)}
                )
                continue

            resp, chain, loop_detected, total_ms = chain_res
            hops = max(0, len([hop for hop in chain if hop[1] in (301, 302, 303, 307, 308)]))

            if loop_detected:
                redirect_issues.append(
                    {"url": page_url, "issue": "Redirect loop detected", "hops": len(chain)}
                )
            elif hops > REDIRECT_HOP_LIMIT:
                redirect_issues.append(
                    {"url": page_url, "issue": f"Redirect chain of {hops} hops (>{REDIRECT_HOP_LIMIT})", "hops": hops}
                )

            if resp is None:
                broken_links.append(
                    {"url": page_url, "type": "internal", "status": "ERROR", "source": page_url, "detail": "Request failed"}
                )
                crawl_map.append({"url": page_url, "depth": depth, "status": "ERROR", "elapsed_ms": round(total_ms, 1), "hops": hops})
                continue

            status_code = resp.status_code
            crawl_map.append(
                {
                    "url": page_url,
                    "depth": depth,
                    "status": status_code,
                    "elapsed_ms": round(total_ms, 1),
                    "hops": hops,
                }
            )

            if status_code >= 400:
                broken_links.append(
                    {"url": page_url, "type": "internal", "status": status_code, "source": link_sources.get(page_url, page_url), "detail": f"HTTP {status_code}"}
                )
                continue

            content_type = resp.headers.get("content-type", "")
            if "text/html" not in content_type.lower():
                continue

            soup = BeautifulSoup(resp.text, "lxml")
            content_hash = hashlib.sha256(
                soup.get_text(" ", strip=True).encode("utf-8", errors="ignore")
            ).hexdigest()
            duplicate_hashes.setdefault(content_hash, []).append(page_url)

            # Collect links and assets
            for img in soup.find_all("img", src=True):
                abs_url = _normalize(urljoin(page_url, img["src"].strip()))
                if abs_url.startswith(("http://", "https://")):
                    assets.append({"url": abs_url, "type": "image", "page": page_url})
            for script in soup.find_all("script", src=True):
                abs_url = _normalize(urljoin(page_url, script["src"].strip()))
                if abs_url.startswith(("http://", "https://")):
                    assets.append({"url": abs_url, "type": "script", "page": page_url})
            for link in soup.find_all("link", href=True):
                rel = link.get("rel", [])
                rel_list = [r.lower() for r in (rel if isinstance(rel, list) else [rel])]
                abs_url = _normalize(urljoin(page_url, link["href"].strip()))
                if "stylesheet" in rel_list and abs_url.startswith(("http://", "https://")):
                    assets.append({"url": abs_url, "type": "stylesheet", "page": page_url})
                elif abs_url and abs_url.startswith(("http://", "https://")) and _is_same_domain(abs_url, base_netloc):
                    # keep internal <link> URLs for the link inventory
                    internal_links_seen.add(abs_url)

            for anchor in soup.find_all("a", href=True):
                href = anchor["href"].strip()
                if not href or href.startswith(("mailto:", "tel:", "javascript:", "#")):
                    continue
                abs_url = _normalize(urljoin(page_url, href))
                parsed = urlparse(abs_url)
                if parsed.scheme not in ("http", "https"):
                    continue
                if link_sources.get(abs_url) is None:
                    link_sources[abs_url] = page_url
                if SOCIAL_DOMAIN_RE.match(abs_url):
                    social_links.add(abs_url)
                    continue
                if _is_same_domain(abs_url, base_netloc):
                    internal_links_seen.add(abs_url)
                    if _is_asset_url(abs_url):
                        assets.append({"url": abs_url, "type": "asset", "page": page_url})
                        continue
                    if abs_url not in visited:
                        queue.append((abs_url, depth + 1))
                else:
                    external_links.add(abs_url)

    # --- External links broken check (capped) ---
    external_list = sorted(external_links)[:MAX_EXTERNAL_CHECKS]
    external_results = await asyncio.gather(
        *(http.get(u, follow_redirects=True) for u in external_list),
        return_exceptions=True,
    )
    external_broken = 0
    for ext_url, res in zip(external_list, external_results):
        if isinstance(res, Exception) or res.response is None:
            broken_links.append(
                {"url": ext_url, "type": "external", "status": "ERROR", "source": link_sources.get(ext_url, start_url), "detail": "Request failed"}
            )
            external_broken += 1
        elif res.response.status_code in (404, 410) or res.response.status_code >= 500:
            broken_links.append(
                {"url": ext_url, "type": "external", "status": res.response.status_code, "source": link_sources.get(ext_url, start_url), "detail": f"HTTP {res.response.status_code}"}
            )
            external_broken += 1

    # --- Asset size checks (capped) ---
    asset_reports: list[dict[str, Any]] = []
    seen_asset_urls: set[str] = set()
    unique_assets: list[dict[str, Any]] = []
    for asset in assets:
        if asset["url"] not in seen_asset_urls:
            seen_asset_urls.add(asset["url"])
            unique_assets.append(asset)
    for asset in unique_assets[:MAX_ASSET_CHECKS]:
        asset_url = asset["url"]
        head_res = await http.head(asset_url)
        size_bytes: int | None = None
        asset_status: int | str = "ERROR"
        head_status: int | None = (
            head_res.response.status_code if head_res.response is not None else None
        )
        if head_res.response is not None and head_status is not None and head_status < 400:
            asset_status = head_status
            content_length = head_res.response.headers.get("content-length")
            if content_length and content_length.isdigit():
                size_bytes = int(content_length)
        # Fall back to GET when HEAD is unavailable/unimplemented (501/405) or errors,
        # so assets on HEAD-less servers aren't falsely reported broken.
        if size_bytes is None or asset_status == "ERROR" or (
            isinstance(asset_status, int) and asset_status >= 400
        ):
            get_res = await http.get(asset_url)
            if get_res.response is not None:
                asset_status = get_res.response.status_code
                size_bytes = len(get_res.response.content)
            elif head_res.response is not None:
                asset_status = head_status if head_status is not None else "ERROR"
        size_kb = round((size_bytes or 0) / 1024, 1)
        flag = ""
        if asset["type"] == "image" and (size_bytes or 0) > IMAGE_SIZE_LIMIT:
            flag = "Large image (>200KB)"
        elif asset["type"] == "script" and (size_bytes or 0) > SCRIPT_SIZE_LIMIT:
            flag = "Large script (>100KB)"
        if isinstance(asset_status, int) and asset_status >= 400:
            broken_links.append(
                {"url": asset_url, "type": "asset", "status": asset_status, "source": asset.get("page", start_url), "detail": f"HTTP {asset_status}"}
            )
        asset_reports.append({"url": asset_url, "type": asset["type"], "size_kb": size_kb, "status": asset_status, "flag": flag})

    large_assets = [a for a in asset_reports if a["flag"]]

    # --- Duplicate content ---
    duplicate_groups = [urls for urls in duplicate_hashes.values() if len(urls) > 1]

    # --- Deep pages ---
    deep_pages = [entry for entry in crawl_map if isinstance(entry["depth"], int) and entry["depth"] > MAX_CRAWL_DEPTH]

    # --- Missing pages (sitemap.xml, robots.txt, favicon.ico) ---
    missing_pages: dict[str, bool] = {}
    for required_path in ("/sitemap.xml", "/robots.txt", "/favicon.ico"):
        req_resp = await http.get(urljoin(start_url, required_path))
        missing_pages[required_path] = bool(
            req_resp.response is not None and req_resp.response.status_code == 200
        )

    # --- Orphan pages (in sitemap but never linked internally) ---
    orphan_pages: list[str] = []
    sitemap_resp = await http.get(urljoin(start_url, "/sitemap.xml"))
    if sitemap_resp.response is not None and sitemap_resp.response.status_code == 200:
        sitemap_urls = _extract_sitemap_urls(sitemap_resp.response.text)
        linked = { _normalize(u) for u in internal_links_seen }
        for sm_url in sitemap_urls:
            sm_norm = _normalize(sm_url)
            if _is_same_domain(sm_norm, base_netloc) and sm_norm not in linked:
                orphan_pages.append(sm_norm)

    # --- Social links resolve ---
    social_list = sorted(social_links)[:MAX_SOCIAL_CHECKS]
    social_results = await asyncio.gather(
        *(http.get(u) for u in social_list),
        return_exceptions=True,
    )
    dead_social: list[str] = []
    unverifiable_social = 0
    for social_url, res in zip(social_list, social_results):
        if isinstance(res, Exception) or res.response is None:
            unverifiable_social += 1
        elif res.response.status_code in (404, 410):
            dead_social.append(social_url)
        elif res.response.status_code in (401, 403, 999):
            unverifiable_social += 1

    # --- Findings ---
    crawled = len(crawl_map)
    findings: list[dict[str, str]] = []

    findings.append(
        {
            "check": "1. Robots.txt & Crawl",
            "status": "INFO" if not respect_robots else "PASS",
            "detail": (
                f"Crawled {crawled} page(s); {robots_skipped} URL(s) skipped by robots.txt rules."
                if respect_robots
                else f"Crawled {crawled} page(s); robots.txt NOT enforced (--ignore-robots)."
            ),
            "recommendation": "Fix robots.txt only if important pages are being unintentionally blocked.",
        }
    )

    counts = {"image": 0, "script": 0, "stylesheet": 0, "asset": 0}
    for asset in assets:
        counts[asset["type"]] = counts.get(asset["type"], 0) + 1
    findings.append(
        {
            "check": "2. Link & Asset Inventory",
            "status": "INFO",
            "detail": (
                f"Internal links: {len(internal_links_seen)} | External links: {len(external_links)} | "
                f"Assets — images: {counts['image']}, scripts: {counts['script']}, css: {counts['stylesheet']}, other: {counts['asset']}."
            ),
            "recommendation": "Review large external dependency and asset count.",
        }
    )

    if broken_links:
        sample = ", ".join(f"{b['url']} ({b['status']})" for b in broken_links[:3])
        findings.append(
            {
                "check": "3. Broken Links",
                "status": "FAIL",
                "detail": f"Found {len(broken_links)} broken link(s)/asset(s): {sample}",
                "recommendation": "Fix or remove broken URLs (404/410/5xx); point external links to working targets.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. Broken Links",
                "status": "PASS",
                "detail": f"No broken links among {len(internal_links_seen)} internal and {len(external_links)} external URL(s).",
                "recommendation": "None.",
            }
        )

    if redirect_issues:
        sample = ", ".join(f"{i['url']} ({i['issue']})" for i in redirect_issues[:3])
        findings.append(
            {
                "check": "4. Redirect Chains",
                "status": "WARN",
                "detail": f"{len(redirect_issues)} redirect issue(s): {sample}",
                "recommendation": f"Shorten redirect chains to <={REDIRECT_HOP_LIMIT} hops and eliminate loops.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. Redirect Chains",
                "status": "PASS",
                "detail": "No redirect loops or chains longer than 3 hops detected.",
                "recommendation": "None.",
            }
        )

    if orphan_pages:
        findings.append(
            {
                "check": "5. Orphan Pages",
                "status": "WARN",
                "detail": f"{len(orphan_pages)} sitemap URL(s) have no internal inbound links (e.g. {', '.join(orphan_pages[:3])}).",
                "recommendation": "Link orphan pages from navigation/content or remove stale sitemap entries.",
            }
        )
    elif sitemap_resp.response is not None and sitemap_resp.response.status_code == 200:
        findings.append(
            {
                "check": "5. Orphan Pages",
                "status": "PASS",
                "detail": "Every sitemap.xml URL receives at least one internal link.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Orphan Pages",
                "status": "INFO",
                "detail": "No sitemap.xml available — orphan detection skipped.",
                "recommendation": "Publish /sitemap.xml so orphan pages can be detected.",
            }
        )

    if duplicate_groups:
        dup_count = sum(len(g) for g in duplicate_groups)
        sample = "; ".join(", ".join(g[:2]) for g in duplicate_groups[:2])
        findings.append(
            {
                "check": "6. Duplicate Content",
                "status": "WARN",
                "detail": f"{dup_count} page(s) share identical content ({len(duplicate_groups)} duplicate group(s)): {sample}.",
                "recommendation": "Consolidate duplicate pages or use canonical tags to point to the preferred URL.",
            }
        )
    else:
        findings.append(
            {
                "check": "6. Duplicate Content",
                "status": "PASS",
                "detail": "No duplicate pages detected (content hashes unique).",
                "recommendation": "None.",
            }
        )

    if deep_pages:
        sample = ", ".join(f"{p['url']} (depth {p['depth']})" for p in deep_pages[:3])
        findings.append(
            {
                "check": "7. Page Depth",
                "status": "WARN",
                "detail": f"{len(deep_pages)} page(s) deeper than {MAX_CRAWL_DEPTH} clicks: {sample}.",
                "recommendation": "Flatten site architecture; important pages should be reachable within 3 clicks.",
            }
        )
    else:
        findings.append(
            {
                "check": "7. Page Depth",
                "status": "PASS",
                "detail": f"All crawled pages are within {MAX_CRAWL_DEPTH} click(s) of the homepage.",
                "recommendation": "None.",
            }
        )

    if large_assets:
        sample = ", ".join(f"{a['url'].split('/')[-1]} ({a['size_kb']}KB)" for a in large_assets[:3])
        findings.append(
            {
                "check": "8. Large Assets",
                "status": "WARN",
                "detail": f"{len(large_assets)} large asset(s): {sample}.",
                "recommendation": "Compress images (<200KB) and minify scripts (<100KB); use WebP/AVIF and lazy-loading.",
            }
        )
    else:
        findings.append(
            {
                "check": "8. Large Assets",
                "status": "PASS",
                "detail": f"No assets exceed size limits (images>200KB, scripts>100KB) across {len(asset_reports)} checked.",
                "recommendation": "None.",
            }
        )

    missing = [path for path, present in missing_pages.items() if not present]
    if missing:
        findings.append(
            {
                "check": "9. Required Site Files",
                "status": "WARN",
                "detail": f"Missing: {', '.join(missing)}.",
                "recommendation": "Publish /sitemap.xml, /robots.txt, and a favicon.ico at the site root.",
            }
        )
    else:
        findings.append(
            {
                "check": "9. Required Site Files",
                "status": "PASS",
                "detail": "sitemap.xml, robots.txt, and favicon.ico all present.",
                "recommendation": "None.",
            }
        )

    if social_links:
        if dead_social:
            findings.append(
                {
                    "check": "10. Social Links",
                    "status": "FAIL",
                    "detail": f"{len(dead_social)} dead social profile(s): {', '.join(dead_social[:3])}.",
                    "recommendation": "Update or remove links to non-existent social profiles.",
                }
            )
        else:
            findings.append(
                {
                    "check": "10. Social Links",
                    "status": "PASS",
                    "detail": f"{len(social_list)} social link(s) checked: {len(dead_social)} dead, {unverifiable_social} unverifiable (403/999 bot-block or network).",
                    "recommendation": "None.",
                }
            )
    else:
        findings.append(
            {
                "check": "10. Social Links",
                "status": "INFO",
                "detail": "No social profile links found on crawled pages.",
                "recommendation": "Add verified social profile links if applicable.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Crawler & Broken Links",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": {
            "pages_crawled": crawled,
            "broken_links_count": len(broken_links),
            "external_links_count": len(external_links),
            "internal_links_count": len(internal_links_seen),
            "broken_links": broken_links,
            "crawl_map": crawl_map,
            "assets": asset_reports,
            "large_assets_count": len(large_assets),
            "redirect_issues": redirect_issues,
            "deep_pages": deep_pages,
            "duplicate_groups": duplicate_groups,
            "orphan_pages": orphan_pages,
            "missing_pages": missing_pages,
            "dead_social_links": dead_social,
            "robots_skipped": robots_skipped,
        },
    }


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
