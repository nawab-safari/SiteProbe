"""HTML quality & markup hygiene lint (duplicate IDs, deprecated tags, inline handlers)."""

import logging
import re
from typing import Any

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

DEPRECATED_TAGS = {"font", "center", "marquee", "strike", "big", "blink", "frameset", "frame"}
INLINE_HANDLER_RE = re.compile(r"^on[a-z]+$")


def find_duplicate_ids(soup: BeautifulSoup) -> list[str]:
    seen: dict[str, int] = {}
    for el in soup.find_all(attrs={"id": True}):
        el_id = str(el["id"]).strip()
        if el_id:
            seen[el_id] = seen.get(el_id, 0) + 1
    return sorted(id_ for id_, count in seen.items() if count > 1)


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Lint the page for common markup defects."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("HTML quality check failed for %s: %s", url, timed.error)
        return {
            "module": "HTML Quality & Standards",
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
            "metrics": metrics,
        }

    try:
        soup = BeautifulSoup(timed.response.content, "lxml")
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.error("HTML quality parse failed for %s: %s", url, exc)
        return {
            "module": "HTML Quality & Standards",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "HTML Parse",
                    "status": "FAIL",
                    "detail": f"Could not parse page HTML: {exc}",
                    "recommendation": "Ensure the server returns valid HTML.",
                }
            ],
            "metrics": metrics,
        }

    # Check 1 — duplicate IDs (break CSS/JS and a11y name computation)
    dup_ids = find_duplicate_ids(soup)
    metrics["duplicate_ids"] = dup_ids[:20]
    if dup_ids:
        findings.append(
            {
                "check": "1. Duplicate IDs",
                "status": "FAIL",
                "detail": f"{len(dup_ids)} duplicate id value(s): {', '.join(dup_ids[:5])}{'…' if len(dup_ids) > 5 else ''}",
                "recommendation": "Make every id unique — duplicate ids break anchors, JS hooks and ARIA references.",
            }
        )
    else:
        findings.append(
            {
                "check": "1. Duplicate IDs",
                "status": "PASS",
                "detail": "All id attributes are unique.",
                "recommendation": "None.",
            }
        )

    # Check 2 — deprecated/obsolete elements
    found_tags = sorted({tag.name for tag in soup.find_all(DEPRECATED_TAGS)})
    metrics["deprecated_tags"] = found_tags
    if found_tags:
        findings.append(
            {
                "check": "2. Deprecated Elements",
                "status": "WARN",
                "detail": f"Obsolete elements in use: {', '.join('<' + t + '>' for t in found_tags)}",
                "recommendation": "Replace with CSS styling and semantic elements (strong/em, etc.).",
            }
        )
    else:
        findings.append(
            {
                "check": "2. Deprecated Elements",
                "status": "PASS",
                "detail": "No deprecated structural elements found.",
                "recommendation": "None.",
            }
        )

    # Check 3 — inline event handlers (XSS surface, unblocks nothing)
    inline_handlers: list[str] = []
    for el in soup.find_all(True):
        for attr in el.attrs:
            if INLINE_HANDLER_RE.match(attr):
                inline_handlers.append(attr)
    metrics["inline_event_handlers"] = len(inline_handlers)
    if inline_handlers:
        findings.append(
            {
                "check": "3. Inline Event Handlers",
                "status": "WARN",
                "detail": f"{len(inline_handlers)} inline handler attribute(s) ({', '.join(sorted(set(inline_handlers))[:6])}).",
                "recommendation": "Move handlers to addEventListener in external JS; enables a strict CSP without unsafe-inline.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. Inline Event Handlers",
                "status": "PASS",
                "detail": "No inline on* handler attributes.",
                "recommendation": "None.",
            }
        )

    # Check 4 — inline style entropy (style= attributes)
    style_attrs = len(soup.find_all(style=True))
    metrics["inline_style_attrs"] = style_attrs
    if style_attrs > 30:
        findings.append(
            {
                "check": "4. Inline Styles",
                "status": "WARN",
                "detail": f"{style_attrs} elements carry style= attributes — blocks a strict style CSP.",
                "recommendation": "Move styles to classes; keep critical CSS inline only when necessary.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. Inline Styles",
                "status": "PASS",
                "detail": f"{style_attrs} inline style attribute(s) (≤30 threshold).",
                "recommendation": "None.",
            }
        )

    # Check 5 — character encoding declaration
    charset_meta = soup.find("meta", attrs={"charset": True})
    http_equiv = soup.find("meta", attrs={"http-equiv": lambda v: v and str(v).lower() == "content-type"})
    if charset_meta or http_equiv:
        findings.append(
            {
                "check": "5. Charset Declaration",
                "status": "PASS",
                "detail": "Character encoding is declared in markup.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Charset Declaration",
                "status": "WARN",
                "detail": "No <meta charset> found — encoding sniffing risk.",
                "recommendation": "Add <meta charset=\"utf-8\"> within the first 1024 bytes.",
            }
        )

    # Check 6 — duplicate attributes on the same tag
    dup_attr_hits = 0
    try:
        from html.parser import HTMLParser

        class _DupAttrChecker(HTMLParser):
            def __init__(self) -> None:
                super().__init__(convert_charrefs=True)
                self.duplicates = 0

            def handle_starttag(self, tag, attrs):
                names = [name.lower() for name, _ in attrs]
                if len(names) != len(set(names)):
                    self.duplicates += 1

        parser = _DupAttrChecker()
        parser.feed(timed.response.text[:1_000_000])
        dup_attr_hits = parser.duplicates
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.debug("Duplicate-attribute scan failed: %s", exc)

    metrics["duplicate_attributes"] = dup_attr_hits
    if dup_attr_hits:
        findings.append(
            {
                "check": "6. Duplicate Attributes",
                "status": "WARN",
                "detail": f"{dup_attr_hits} tag(s) carry duplicate attributes (invalid HTML).",
                "recommendation": "Remove duplicate attributes — parsers silently keep the first.",
            }
        )
    else:
        findings.append(
            {
                "check": "6. Duplicate Attributes",
                "status": "PASS",
                "detail": "No duplicate attributes detected.",
                "recommendation": "None.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "HTML Quality & Standards",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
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
