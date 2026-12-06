"""Passive XSS hygiene and attack-surface audit module."""

import logging
from typing import Any

from bs4 import BeautifulSoup

from config import AuditConfig
from utils.http import HttpClient


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Perform passive XSS hygiene and configuration checks."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("XSS hygiene check failed for %s: %s", url, timed.error)
        return {
            "module": "XSS Hygiene & Surface",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Page Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify target URL is reachable.",
                }
            ],
            "metrics": {},
        }

    resp = timed.response
    headers = resp.headers
    soup = BeautifulSoup(resp.text, "lxml")

    # 1. CSP script-src / unsafe-inline / unsafe-eval
    csp = headers.get("Content-Security-Policy", "")
    if not csp:
        findings.append(
            {
                "check": "CSP XSS Protection",
                "status": "WARN",
                "detail": "No Content-Security-Policy header found.",
                "recommendation": "Implement a strict CSP without 'unsafe-inline' or 'unsafe-eval'.",
            }
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(
            {
                "check": "CSP XSS Protection",
                "status": "WARN",
                "detail": "CSP permits 'unsafe-inline' or 'unsafe-eval'.",
                "recommendation": "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes.",
            }
        )
    else:
        findings.append(
            {
                "check": "CSP XSS Protection",
                "status": "PASS",
                "detail": "CSP is present without 'unsafe-inline' or 'unsafe-eval'.",
                "recommendation": "None.",
            }
        )

    # 2. Cookie HttpOnly & Secure flags
    set_cookies = resp.headers.get_list("set-cookie")
    metrics["cookies_count"] = len(set_cookies)
    if not set_cookies:
        findings.append(
            {
                "check": "Cookie Security Flags",
                "status": "PASS",
                "detail": "No Set-Cookie headers returned on initial page.",
                "recommendation": "None.",
            }
        )
    else:
        missing_httponly = sum(1 for c in set_cookies if "httponly" not in c.lower())
        if missing_httponly > 0:
            findings.append(
                {
                    "check": "Cookie Security Flags",
                    "status": "WARN",
                    "detail": f"{missing_httponly}/{len(set_cookies)} cookies missing HttpOnly flag.",
                    "recommendation": "Set HttpOnly on session and sensitive cookies.",
                }
            )
        else:
            findings.append(
                {
                    "check": "Cookie Security Flags",
                    "status": "PASS",
                    "detail": f"All {len(set_cookies)} cookies set HttpOnly.",
                    "recommendation": "None.",
                }
            )

    # 3. Inline scripts & event handlers
    inline_scripts = [s for s in soup.find_all("script") if not s.get("src")]
    inline_handlers = 0
    js_uris = 0
    for tag in soup.find_all(True):
        for attr, val in tag.attrs.items():
            if attr.lower().startswith("on"):
                inline_handlers += 1
            if isinstance(val, str) and val.strip().lower().startswith("javascript:"):
                js_uris += 1

    metrics["inline_scripts"] = len(inline_scripts)
    metrics["inline_event_handlers"] = inline_handlers
    metrics["javascript_uris"] = js_uris

    if inline_handlers > 0 or js_uris > 0:
        findings.append(
            {
                "check": "Inline JS Handlers & URIs",
                "status": "WARN",
                "detail": f"Found {inline_handlers} inline on* handlers and {js_uris} javascript: URIs.",
                "recommendation": "Move inline event handlers to external scripts.",
            }
        )
    else:
        findings.append(
            {
                "check": "Inline JS Handlers & URIs",
                "status": "PASS",
                "detail": "No inline on* event handlers or javascript: URIs detected.",
                "recommendation": "None.",
            }
        )

    # 4. Input surface inventory
    forms = soup.find_all("form")
    inputs = soup.find_all(["input", "textarea", "select"])
    metrics["forms_count"] = len(forms)
    metrics["inputs_count"] = len(inputs)
    findings.append(
        {
            "check": "Input Surface Inventory",
            "status": "INFO",
            "detail": f"Detected {len(forms)} form(s) and {len(inputs)} input control(s).",
            "recommendation": "Ensure all user inputs are validated and contextually output-encoded.",
        }
    )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "XSS Hygiene & Surface",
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
