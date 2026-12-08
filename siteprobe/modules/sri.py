"""Subresource Integrity (SRI) audit — third-party scripts/styles without integrity hashes."""

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient


def _is_third_party(asset_url: str, page_host: str) -> bool:
    try:
        host = urlparse(asset_url).hostname or ""
    except ValueError:
        return False
    return bool(host) and host.lower() != page_host.lower()


def _algorithm_strength(integrity: str) -> str:
    algos = {token.split("-", 1)[0].lower() for token in integrity.split()}
    for algo in ("sha512", "sha384"):
        if algo in algos:
            return algo
    if "sha256" in algos:
        return "sha256"
    return "unknown"


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Check that cross-origin scripts and styles carry SRI hashes."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"third_party_assets": 0, "with_integrity": 0, "weak_algo": 0}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("SRI check failed for %s: %s", url, timed.error)
        return {
            "module": "Subresource Integrity",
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
        page_host = urlparse(url).hostname or ""
        soup = BeautifulSoup(timed.response.content, "lxml")
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.error("SRI parse failed for %s: %s", url, exc)
        return {
            "module": "Subresource Integrity",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "HTML Parse",
                    "status": "FAIL",
                    "detail": f"Could not parse page HTML: {exc}",
                    "recommendation": "Ensure the page returns valid HTML.",
                }
            ],
            "metrics": metrics,
        }

    third_party: list[dict[str, str]] = []
    for script in soup.find_all("script", src=True):
        abs_url = urljoin(url, script["src"].strip())
        if abs_url.startswith(("http://", "https://")) and _is_third_party(abs_url, page_host):
            third_party.append(
                {
                    "kind": "script",
                    "url": abs_url,
                    "integrity": (script.get("integrity") or "").strip(),
                    "crossorigin": (script.get("crossorigin") or "").strip(),
                }
            )
    for link in soup.find_all("link"):
        rel = link.get("rel") or []
        rel_list = [r.lower() for r in (rel if isinstance(rel, list) else [rel])]
        if "stylesheet" not in rel_list:
            continue
        href = (link.get("href") or "").strip()
        if not href:
            continue
        abs_url = urljoin(url, href)
        if abs_url.startswith(("http://", "https://")) and _is_third_party(abs_url, page_host):
            third_party.append(
                {
                    "kind": "stylesheet",
                    "url": abs_url,
                    "integrity": (link.get("integrity") or "").strip(),
                    "crossorigin": (link.get("crossorigin") or "").strip(),
                }
            )

    metrics["third_party_assets"] = len(third_party)

    if not third_party:
        findings.append(
            {
                "check": "1. Third-Party Assets",
                "status": "PASS",
                "detail": "No third-party scripts/stylesheets found.",
                "recommendation": "None.",
            }
        )
    else:
        missing: list[str] = []
        weak: list[str] = []
        no_cors: list[str] = []
        for asset in third_party:
            if asset["integrity"]:
                metrics["with_integrity"] += 1
                algo = _algorithm_strength(asset["integrity"])
                if algo == "sha256":
                    weak.append(asset["url"])
                    metrics["weak_algo"] += 1
                if not asset["crossorigin"]:
                    no_cors.append(asset["url"])
            else:
                missing.append(asset["url"])

        if missing:
            findings.append(
                {
                    "check": "2. Missing Integrity Hashes",
                    "status": "FAIL" if len(missing) > 1 else "WARN",
                    "detail": f"{len(missing)}/{len(third_party)} third-party assets lack integrity=: {', '.join(missing[:3])}{'…' if len(missing) > 3 else ''}",
                    "recommendation": "Add integrity=sha384-… (and crossorigin=anonymous) to all CDN scripts/styles; generate with openssl dgst -sha384 -binary.",
                }
            )
        else:
            findings.append(
                {
                    "check": "2. Missing Integrity Hashes",
                    "status": "PASS",
                    "detail": f"All {len(third_party)} third-party assets carry integrity attributes.",
                    "recommendation": "None.",
                }
            )
        if weak:
            findings.append(
                {
                    "check": "3. Hash Algorithm Strength",
                    "status": "WARN",
                    "detail": f"sha256-only integrity on {len(weak)} asset(s) — sha384/sha512 preferred.",
                    "recommendation": "Regenerate integrity hashes with sha384 or sha512.",
                }
            )
        if no_cors:
            findings.append(
                {
                    "check": "4. crossorigin Attribute",
                    "status": "WARN",
                    "detail": f"{len(no_cors)} asset(s) with integrity but no crossorigin attribute.",
                    "recommendation": "Add crossorigin='anonymous' — required for SRI on cross-origin requests.",
                }
            )

    # Asset coverage note
    metrics["integrity_coverage_pct"] = (
        round(100 * metrics["with_integrity"] / len(third_party), 1) if third_party else 100.0
    )
    findings.append(
        {
            "check": "5. Coverage",
            "status": "INFO",
            "detail": f"SRI coverage: {metrics['integrity_coverage_pct']}% of {len(third_party)} third-party assets.",
            "recommendation": "Aim for 100% on all cross-origin scripts/styles.",
        }
    )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Subresource Integrity",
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
