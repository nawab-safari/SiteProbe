"""Client-side JavaScript library vulnerability scan (passive signatures)."""

import logging
import re
from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient


def _sig(name_pattern: str) -> str:
    """Build a tolerant signature: (name) not followed by a letter, then a semver."""
    return rf"(?:{name_pattern})(?![a-z])[^0-9]{{0,20}}?(\d+)\.(\d+)\.(\d+)"


# (library, regex-with-version-group, affected-below-version, summary)
SIGNATURES: list[tuple[str, str, tuple[int, int, int], str]] = [
    ("jQuery", _sig(r"jquery(?:\.min|\.slim)?"), (3, 5, 0), "CVE-2020-11022/11023 — XSS in html()"),
    ("jQuery UI", _sig(r"jquery[-.]ui(?:\.min)?|jqueryui"), (1, 13, 0), "CVE-2021-41182 — XSS in datepicker"),
    ("AngularJS", _sig(r"angular(?:js)?"), (1, 8, 0), "EOL; CVE-2022-25869 — XSS via $compile"),
    ("lodash", _sig(r"lodash"), (4, 17, 21), "CVE-2021-23337 — command injection"),
    ("Bootstrap", _sig(r"bootstrap"), (4, 3, 1), "CVE-2019-8331 — XSS in tooltip/popover"),
    ("Moment.js", _sig(r"moment(?:\.js)?"), (2, 29, 4), "CVE-2022-24785 — path traversal"),
    ("Vue.js 2", _sig(r"vue(?:\.runtime)?(?:\.global)?(?:\.min)?"), (2, 7, 0), "Vue 2 EOL; template injection class issues"),
    ("React DOM", _sig(r"react[-.]dom"), (16, 14, 0), "Legacy React; upgrade to 18+"),
    ("Handlebars", _sig(r"handlebars"), (4, 7, 7), "CVE-2021-23369 — RCE via compiler"),
    ("Axios", _sig(r"axios"), (1, 6, 0), "CVE-2023-45857 — CSRF token leak"),
]

UNVERSIONED_HINTS = ("jquery", "lodash", "bootstrap", "angular", "moment", "vue", "axios", "handlebars")


def _version_tuple(match: re.Match[str]) -> tuple[int, int, int]:
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _is_vulnerable(found: tuple[int, int, int], affected_below: tuple[int, int, int]) -> bool:
    return found < affected_below


def scan_text(text: str) -> list[dict[str, str]]:
    """Return vulnerability-like findings from arbitrary text (URLs, comments)."""
    issues: list[dict[str, str]] = []
    lowered = text.lower()
    for lib, pattern, below, summary in SIGNATURES:
        match = re.search(pattern, lowered)
        if match and _is_vulnerable(_version_tuple(match), below):
            found = ".".join(match.groups())
            issues.append(
                {
                    "library": lib,
                    "version": found,
                    "summary": summary,
                    "evidence": match.group(0),
                }
            )
    return issues


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Detect known-vulnerable client-side JavaScript libraries from URLs and HTML."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"scripts_scanned": 0, "libraries_flagged": 0}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("JS CVE scan failed for %s: %s", url, timed.error)
        return {
            "module": "Client-Side JS Library CVEs",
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
        html = timed.response.text
        soup = BeautifulSoup(timed.response.content, "lxml")
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.error("JS CVE parse failed for %s: %s", url, exc)
        return {
            "module": "Client-Side JS Library CVEs",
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

    flagged: list[dict[str, str]] = []
    unversioned: list[str] = []
    evidence_seen: set[str] = set()

    scripts = soup.find_all("script", src=True)
    metrics["scripts_scanned"] = len(scripts)

    for script in scripts:
        src_url = urljoin(url, script["src"].strip())
        for issue in scan_text(src_url):
            key = (issue["library"], issue["version"])
            if key not in evidence_seen:
                evidence_seen.add(key)
                issue["location"] = src_url
                flagged.append(issue)
        lowered = src_url.lower()
        if not re.search(r"\d+\.\d+\.\d+", lowered) and any(hint in lowered for hint in UNVERSIONED_HINTS):
            unversioned.append(src_url)

    # Inline scripts can embed library banners/version strings
    for script in soup.find_all("script", src=False):
        body = script.get_text()[:4096]  # cap read for pathological pages
        for issue in scan_text(body):
            key = (issue["library"], issue["version"])
            if key not in evidence_seen:
                evidence_seen.add(key)
                issue["location"] = "inline script"
                flagged.append(issue)

    # HTML comments sometimes carry versions (e.g. <!-- jQuery v3.3.1 -->)
    for issue in scan_text(html[:200_000]):
        key = (issue["library"], issue["version"])
        if key not in evidence_seen:
            evidence_seen.add(key)
            issue["location"] = "page HTML"
            flagged.append(issue)

    metrics["libraries_flagged"] = len(flagged)

    if flagged:
        for issue in flagged[:10]:  # cap noise
            findings.append(
                {
                    "check": f"Vulnerable: {issue['library']} {issue['version']}",
                    "status": "FAIL",
                    "detail": f"{issue['summary']} (found in {issue['location']}).",
                    "recommendation": f"Upgrade {issue['library']} to a fixed release.",
                    "url": issue.get("location", url),
                    "parameter": "n/a",
                    "type": "Outdated client library",
                    "severity": "High" if issue["library"] in ("jQuery", "lodash", "Handlebars") else "Medium",
                    "fix": f"Upgrade {issue['library']} to the latest patched version and re-test.",
                }
            )
    else:
        findings.append(
            {
                "check": "1. Known-Vulnerable Libraries",
                "status": "PASS",
                "detail": f"No known-vulnerable client libraries detected across {len(scripts)} script(s).",
                "recommendation": "None.",
            }
        )

    if unversioned:
        findings.append(
            {
                "check": "2. Unversioned Library Hints",
                "status": "INFO",
                "detail": f"{len(unversioned)} script(s) reference libraries without visible versions — manual review suggested.",
                "recommendation": "Pin explicit library versions so scanners and humans can assess them.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Client-Side JS Library CVEs",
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
