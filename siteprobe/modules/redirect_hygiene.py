"""Redirect & URL hygiene module — redirect chains, canonical targets, URL sanity."""

import logging
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

MAX_HOPS_WARN = 2
MAX_HOPS_FAIL = 4


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Trace the redirect chain for the target and check URL hygiene."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Redirect check failed for %s: %s", url, timed.error)
        detail = f"Could not fetch {url}: {timed.error}"
        is_loop = "redirect" in (timed.error or "").lower()
        return {
            "module": "Redirect & URL Hygiene",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "1. Redirect Chain",
                    "status": "FAIL",
                    "detail": detail + (" (redirect limit/loop reached)" if is_loop else ""),
                    "recommendation": "Fix redirect loops; keep chains to a single hop.",
                }
            ],
            "metrics": metrics,
        }

    resp = timed.response
    history = list(resp.history or [])
    final_url = str(resp.url)
    chain = [str(hop.url) for hop in history] + [final_url]
    metrics["redirect_chain"] = chain
    metrics["hops"] = len(history)
    metrics["final_url"] = final_url

    # 1. Redirect chain length
    hops = len(history)
    if hops == 0:
        findings.append({"check": "1. Redirect Chain", "status": "PASS",
                         "detail": "No redirects — URL responds directly.",
                         "recommendation": "None."})
    elif hops <= MAX_HOPS_WARN:
        findings.append({"check": "1. Redirect Chain", "status": "PASS",
                         "detail": f"{hops} redirect hop(s): {' → '.join(chain)}.",
                         "recommendation": "None."})
    elif hops <= MAX_HOPS_FAIL:
        findings.append({"check": "1. Redirect Chain", "status": "WARN",
                         "detail": f"{hops} redirect hop(s): {' → '.join(chain)}.",
                         "recommendation": "Collapse chains — each hop leaks SEO equity and adds latency."})
    else:
        findings.append({"check": "1. Redirect Chain", "status": "FAIL",
                         "detail": f"{hops} redirect hop(s): {' → '.join(chain)}.",
                         "recommendation": "Reduce to a single redirect; long chains hurt crawl budget and UX."})

    # 2. Final URL is HTTPS
    final_scheme = urlparse(final_url).scheme
    if final_scheme == "https":
        findings.append({"check": "2. HTTPS Destination", "status": "PASS",
                         "detail": f"Final URL uses HTTPS: {final_url}.",
                         "recommendation": "None."})
    else:
        findings.append({"check": "2. HTTPS Destination", "status": "FAIL",
                         "detail": f"Final URL is not HTTPS: {final_url}.",
                         "recommendation": "Serve everything over HTTPS with HSTS."})

    # 3. www / non-www consistency (informational)
    parsed = urlparse(final_url)
    host = parsed.hostname or ""
    starts_www = host.startswith("www.")
    metrics["host"] = host
    metrics["www"] = starts_www
    findings.append({"check": "3. Host Canonicalization", "status": "INFO",
                     "detail": f"Canonical host is {'www.' if starts_www else ''}{host} — ensure ONE variant is redirected to the other.",
                     "recommendation": "Pick www or apex consistently and 301 the other."})

    # 4. Canonical link matches final URL
    soup = BeautifulSoup(resp.text, "lxml")
    canonical_href = None
    link = soup.find("link", attrs={"rel": lambda v: v and "canonical" in (v if isinstance(v, list) else [v])})
    if link and link.get("href"):
        canonical_href = link["href"].strip()
    metrics["canonical"] = canonical_href
    if canonical_href:
        canon_norm = canonical_href.rstrip("/")
        final_norm = final_url.rstrip("/")
        if canon_norm == final_norm:
            findings.append({"check": "4. Canonical Match", "status": "PASS",
                             "detail": f"Canonical matches final URL: {canonical_href}.",
                             "recommendation": "None."})
        else:
            findings.append({"check": "4. Canonical Match", "status": "WARN",
                             "detail": f"Canonical ({canonical_href}) ≠ final URL ({final_url}).",
                             "recommendation": "Make the canonical self-referential unless the difference is intentional."})
    else:
        findings.append({"check": "4. Canonical Match", "status": "WARN",
                         "detail": "No <link rel=\"canonical\"> found.",
                         "recommendation": "Add a self-referential canonical link."})

    # 5. Default port / index.html hygiene in final URL
    issues: list[str] = []
    try:
        explicit_port = parsed.port
    except ValueError:  # e.g. out-of-range port in URL
        explicit_port = None
    if explicit_port in (80, 443):
        issues.append(f"explicit default port :{explicit_port}")
    tail = parsed.path.rstrip("/").rsplit("/", 1)[-1].lower()
    if tail in ("index.html", "index.htm", "default.aspx", "index.php"):
        issues.append(f"index file '{tail}' in URL path")
    elif parsed.path not in ("", "/") and parsed.path.endswith("/"):
        pass  # trailing slash is fine
    if issues:
        findings.append({"check": "5. URL Hygiene", "status": "WARN",
                         "detail": f"URL contains: {', '.join(issues)}.",
                         "recommendation": "Strip default ports and index-file names; use clean directory URLs."})
    else:
        findings.append({"check": "5. URL Hygiene", "status": "PASS",
                         "detail": "No default-port or index-file debris in the final URL.",
                         "recommendation": "None."})

    # 6. Session-id style query params in URLs (common leak)
    query = parsed.query.lower()
    if any(sid in query for sid in ("sessionid=", "sid=", "phpsessid=", "jsessionid=", "aspsessionid=")):
        findings.append({"check": "6. Session in URL", "status": "FAIL",
                         "detail": f"Session identifier found in URL query: {parsed.query[:80]}.",
                         "recommendation": "Move session IDs into cookies; strip them from URLs and canonicals."})
    else:
        findings.append({"check": "6. Session in URL", "status": "PASS",
                         "detail": "No session identifiers in the URL query string.",
                         "recommendation": "None."})

    # 7. URL length / casing
    length_warn = len(final_url) > 150
    has_space_or_uppercase = any(c.isupper() for c in parsed.path)
    if length_warn or has_space_or_uppercase:
        detail_bits = []
        if length_warn:
            detail_bits.append(f"length {len(final_url)} > 150")
        if has_space_or_uppercase:
            detail_bits.append("uppercase letters in path")
        findings.append({"check": "7. URL Style", "status": "WARN",
                         "detail": f"URL style issues: {', '.join(detail_bits)}.",
                         "recommendation": "Use short, lowercase, hyphenated URLs."})
    else:
        findings.append({"check": "7. URL Style", "status": "PASS",
                         "detail": f"URL is {len(final_url)} chars, lowercase path.",
                         "recommendation": "None."})

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Redirect & URL Hygiene",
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
