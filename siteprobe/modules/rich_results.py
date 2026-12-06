"""Rich results validator — JSON-LD structured data by @type + OG/Twitter cards."""

import json
import logging
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

# Required-ish properties per common schema.org types (non-exhaustive).
REQUIRED_PROPS: dict[str, tuple[str, ...]] = {
    "Article": ("headline",),
    "NewsArticle": ("headline",),
    "BlogPosting": ("headline",),
    "WebPage": (),
    "Product": ("name",),
    "Recipe": ("name",),
    "FAQPage": ("mainEntity",),
    "HowTo": ("name", "step"),
    "Organization": ("name",),
    "LocalBusiness": ("name", "address"),
    "BreadcrumbList": ("itemListElement",),
    "Event": ("name", "startDate"),
    "Person": ("name",),
    "WebSite": (),
    "VideoObject": ("name", "thumbnailUrl"),
}

OG_REQUIRED = ("og:title", "og:type", "og:image", "og:url")
TWITTER_REQUIRED = ("twitter:card",)


def _flatten(node: Any) -> list[dict[str, Any]]:
    """Yield all dicts in a JSON-LD structure (incl. @graph and nested items)."""
    out: list[dict[str, Any]] = []

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            out.append(item)
            for value in item.values():
                if isinstance(value, (dict, list)):
                    visit(value)
        elif isinstance(item, list):
            for value in item:
                visit(value)

    visit(node)
    return out


def _types_of(node: dict[str, Any]) -> list[str]:
    t = node.get("@type")
    if isinstance(t, str):
        return [t]
    if isinstance(t, list):
        return [str(x) for x in t]
    return []


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Validate JSON-LD blocks and social card meta tags."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Rich results check failed for %s: %s", url, timed.error)
        return {
            "module": "Rich Results Validator",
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

    soup = BeautifulSoup(timed.response.text, "lxml")

    # 1. JSON-LD blocks parse and carry @type
    jsonld_blocks: list[Any] = []
    parse_errors = 0
    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        raw = script.string or script.get_text() or ""
        raw = raw.strip()
        if not raw:
            continue
        try:
            jsonld_blocks.append(json.loads(raw))
        except json.JSONDecodeError:
            parse_errors += 1

    typed_nodes: list[tuple[str, dict[str, Any]]] = []
    for block in jsonld_blocks:
        for node in _flatten(block):
            for t in _types_of(node):
                typed_nodes.append((t, node))

    metrics["jsonld_blocks"] = len(jsonld_blocks)
    metrics["jsonld_parse_errors"] = parse_errors
    metrics["jsonld_types"] = sorted({t for t, _ in typed_nodes})

    if parse_errors:
        findings.append({"check": "1. JSON-LD Syntax", "status": "FAIL",
                         "detail": f"{parse_errors} JSON-LD block(s) failed to parse.",
                         "recommendation": "Fix JSON syntax; validate with Google's Rich Results Test."})
    elif jsonld_blocks:
        findings.append({"check": "1. JSON-LD Syntax", "status": "PASS",
                         "detail": f"{len(jsonld_blocks)} JSON-LD block(s) parse cleanly.",
                         "recommendation": "None."})
    else:
        findings.append({"check": "1. JSON-LD Syntax", "status": "WARN",
                         "detail": "No JSON-LD structured data found.",
                         "recommendation": "Add schema.org JSON-LD (Article/Organization/WebSite/Product…)."})

    # 2. @type presence & required properties
    if typed_nodes:
        missing: list[str] = []
        for t, node in typed_nodes:
            required = REQUIRED_PROPS.get(t)
            if required is None:
                continue
            absent = [prop for prop in required if prop not in node]
            if absent:
                missing.append(f"{t} missing {', '.join(absent)}")
        if missing:
            findings.append({"check": "2. Required Properties", "status": "WARN",
                             "detail": f"Incomplete structured data: {'; '.join(missing[:5])}.",
                             "recommendation": "Populate required properties for each schema.org type."})
        else:
            findings.append({"check": "2. Required Properties", "status": "PASS",
                             "detail": f"Required properties present for: {', '.join(sorted({t for t, _ in typed_nodes}))}.",
                             "recommendation": "None."})
    else:
        findings.append({"check": "2. Required Properties", "status": "INFO",
                         "detail": "No typed JSON-LD nodes found.",
                         "recommendation": "None."})

    # 3. @id / canonical consistency
    page_url = url
    id_urls = [node["@id"] for node in _flatten(jsonld_blocks) if isinstance(node.get("@id"), str)]
    metrics["jsonld_ids"] = id_urls[:5]
    same_host_issues = [i for i in id_urls if urlparse(i).netloc and urlparse(i).netloc != urlparse(page_url).netloc]
    if not id_urls:
        findings.append({"check": "3. @id Consistency", "status": "INFO",
                         "detail": "No @id values found (optional).",
                         "recommendation": "None."})
    elif same_host_issues:
        findings.append({"check": "3. @id Consistency", "status": "WARN",
                         "detail": f"{len(same_host_issues)}/{len(id_urls)} @id value(s) point at other hosts.",
                         "recommendation": "Keep @id on the same host as the canonical URL."})
    else:
        findings.append({"check": "3. @id Consistency", "status": "PASS",
                         "detail": f"{len(id_urls)} @id value(s) reference this host or are host-relative.",
                         "recommendation": "None."})

    # 4. Open Graph coverage
    og: dict[str, str] = {}
    for meta in soup.find_all("meta"):
        prop = (meta.get("property") or "").lower()
        name = (meta.get("name") or "").lower()
        key = prop if prop.startswith("og:") else (name if name.startswith("og:") else "")
        if key:
            og[key] = meta.get("content", "")
    missing_og = [prop for prop in OG_REQUIRED if not og.get(prop)]
    metrics["open_graph"] = og
    if not missing_og:
        findings.append({"check": "4. Open Graph Tags", "status": "PASS",
                         "detail": f"og:title/type/image/url present ({len(og)} og:* tags).",
                         "recommendation": "None."})
    else:
        findings.append({"check": "4. Open Graph Tags", "status": "WARN",
                         "detail": f"Missing Open Graph tag(s): {', '.join(missing_og)}.",
                         "recommendation": "Add og:title, og:type, og:image, og:url for rich social previews."})

    # 5. Twitter card
    twitter_card = ""
    for meta in soup.find_all("meta"):
        name = (meta.get("name") or "").lower()
        if name in ("twitter:card", "twitter:title", "twitter:image") and name == "twitter:card":
            twitter_card = meta.get("content", "")
    metrics["twitter_card"] = twitter_card or "missing"
    if twitter_card:
        findings.append({"check": "5. Twitter Card", "status": "PASS",
                         "detail": f"twitter:card = {twitter_card!r}.",
                         "recommendation": "None."})
    else:
        findings.append({"check": "5. Twitter Card", "status": "WARN",
                         "detail": "No twitter:card meta tag found.",
                         "recommendation": "Add twitter:card (summary or summary_large_image) and twitter:title/image."})

    # 6. OG image dimensions/format (if fetchable-ish hint only)
    og_image = og.get("og:image", "")
    if og_image:
        is_https = og_image.startswith("https://")
        has_dims = bool(og.get("og:image:width")) and bool(og.get("og:image:height"))
        detail = f"og:image: {og_image[:80]}" + ("" if is_https else " (NOT https)") + ("" if has_dims else " (no width/height)")
        if not is_https:
            findings.append({"check": "6. OG Image", "status": "WARN",
                             "detail": detail,
                             "recommendation": "Serve og:image over HTTPS and declare og:image:width/height."})
        else:
            findings.append({"check": "6. OG Image", "status": "PASS" if has_dims else "INFO",
                             "detail": detail,
                             "recommendation": "Add og:image:width/height for faster unfurling." if not has_dims else "None."})
    else:
        findings.append({"check": "6. OG Image", "status": "INFO",
                         "detail": "No og:image set — covered by check 4.",
                         "recommendation": "None."})

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Rich Results Validator",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


def _calculate_score(findings: list[dict[str, str]]) -> int:
    scored = [f for f in findings if f["status"] not in ("INFO",)]
    if not scored:
        return 100
    points = 0.0
    for f in scored:
        if f["status"] == "PASS":
            points += 1.0
        elif f["status"] == "WARN":
            points += 0.5
    return round((points / len(scored)) * 100)
