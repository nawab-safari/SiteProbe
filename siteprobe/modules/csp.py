"""Deep Content-Security-Policy analysis (beyond present/absent)."""

import logging
from typing import Any

from config import AuditConfig
from utils.http import HttpClient


def _parse_csp(header: str) -> dict[str, list[str]]:
    """Parse a CSP header into {directive: [sources]}. Duplicate directives keep the first (per spec)."""
    directives: dict[str, list[str]] = {}
    for chunk in header.split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name not in directives:  # first occurrence wins per CSP spec
            directives[name] = parts[1:]
    return directives


def _source_hosts(sources: list[str]) -> list[str]:
    hosts = []
    for src in sources:
        if src in ("'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'"):
            continue
        hosts.append(src)
    return hosts


def _is_wildcard_host(src: str) -> bool:
    return src == "*" or src.startswith(("*.", "http://*", "https://*"))


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Parse and grade the Content-Security-Policy header."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("CSP check failed for %s: %s", url, timed.error)
        return {
            "module": "CSP Deep Analyzer",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Policy Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": metrics,
        }

    headers = timed.response.headers
    # CSP can also be delivered as a <meta http-equiv="Content-Security-Policy"> tag
    csp = headers.get("Content-Security-Policy", "")
    report_only = headers.get("Content-Security-Policy-Report-Only", "")
    soup = None
    if not csp:
        try:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(timed.response.content, "lxml")
            meta = soup.find("meta", attrs={"http-equiv": lambda v: v and str(v).lower() == "content-security-policy"})
            if meta:
                csp = str(meta.get("content") or "").strip()
                metrics["delivery"] = "meta tag"
        except Exception as exc:  # parsing must never crash the module  # noqa: BLE001 — audit modules must never crash
            logger.debug("CSP meta-tag scan failed: %s", exc)
    else:
        metrics["delivery"] = "header"

    if not csp:
        if report_only:
            findings.append(
                {
                    "check": "1. Policy Present",
                    "status": "WARN",
                    "detail": "Only Content-Security-Policy-Report-Only is set — enforcement is OFF.",
                    "recommendation": "Switch to Content-Security-Policy (enforce) once the report-only phase is clean.",
                }
            )
            metrics["policy"] = "report-only"
            score = 60
            return {
                "module": "CSP Deep Analyzer",
                "score": score,
                "status": "WARN",
                "findings": findings,
                "metrics": metrics,
            }
        findings.append(
            {
                "check": "1. Policy Present",
                "status": "FAIL",
                "detail": "No Content-Security-Policy found (header or <meta>).",
                "recommendation": "Deploy a strict CSP; start with default-src 'self' and tighten per-resource.",
            }
        )
        return {
            "module": "CSP Deep Analyzer",
            "score": 0,
            "status": "FAIL",
            "findings": findings,
            "metrics": metrics,
        }

    metrics["policy"] = csp[:500]
    directives = _parse_csp(csp)
    metrics["directives"] = sorted(directives)
    # Check 2 — default-src baseline
    default_src = directives.get("default-src", [])
    if not default_src:
        findings.append(
            {
                "check": "2. default-src Baseline",
                "status": "FAIL",
                "detail": "No default-src — resources without an explicit directive fall back to allow-all.",
                "recommendation": "Add default-src 'self' as a fallback for all fetch directives.",
            }
        )
    elif "'none'" in default_src:
        findings.append(
            {
                "check": "2. default-src Baseline",
                "status": "PASS",
                "detail": "default-src 'none' (deny-by-default).",
                "recommendation": "None.",
            }
        )
    elif "'self'" in default_src:
        findings.append(
            {
                "check": "2. default-src Baseline",
                "status": "PASS",
                "detail": "default-src 'self'.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "2. default-src Baseline",
                "status": "WARN",
                "detail": f"default-src allows: {' '.join(default_src)}",
                "recommendation": "Prefer default-src 'self' (or 'none' with explicit directives).",
            }
        )

    # Check 3 — script-src safety (unsafe-inline / unsafe-eval / wildcards)
    script_src = directives.get("script-src", directives.get("default-src", []))
    script_issues: list[str] = []
    if "'unsafe-inline'" in script_src:
        script_issues.append("unsafe-inline")
    if "'unsafe-eval'" in script_src:
        script_issues.append("unsafe-eval")
    if any(_is_wildcard_host(s) for s in _source_hosts(script_src)):
        script_issues.append("wildcard host")
    if not script_src:
        findings.append(
            {
                "check": "3. script-src",
                "status": "WARN",
                "detail": "No script-src — scripts inherit default-src.",
                "recommendation": "Set an explicit script-src with 'self' and nonces/hashes.",
            }
        )
    elif script_issues:
        findings.append(
            {
                "check": "3. script-src",
                "status": "FAIL",
                "detail": f"script-src weaknesses: {', '.join(script_issues)}.",
                "recommendation": "Remove unsafe-inline/unsafe-eval; use nonces or hashes; pin hosts explicitly.",
            }
        )
    else:
        uses_nonce = any(s.startswith("'nonce-") for s in script_src)
        uses_hash = any(s.startswith("'sha") for s in script_src)
        detail = "script-src clean"
        if uses_nonce:
            detail += " (nonce-based)"
        elif uses_hash:
            detail += " (hash-based)"
        findings.append(
            {
                "check": "3. script-src",
                "status": "PASS",
                "detail": f"{detail}: {' '.join(script_src)[:80]}",
                "recommendation": "None.",
            }
        )

    # Check 4 — missing critical hardening directives
    missing: list[str] = []
    for directive in ("object-src", "base-uri", "frame-ancestors", "form-action"):
        if directive in directives:
            val = directives[directive]
            if directive == "object-src" and "'none'" not in val:
                missing.append("object-src without 'none'")
            elif directive == "base-uri" and not val:
                missing.append("base-uri empty")
        else:
            missing.append(directive)
    if missing:
        findings.append(
            {
                "check": "4. Hardening Directives",
                "status": "WARN",
                "detail": f"Review/tighten: {', '.join(missing)}.",
                "recommendation": "Add object-src 'none', base-uri 'self', frame-ancestors 'self', form-action 'self'.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. Hardening Directives",
                "status": "PASS",
                "detail": "object-src, base-uri, frame-ancestors and form-action are all set.",
                "recommendation": "None.",
            }
        )

    # Check 5 — mixed sources / http: directives
    http_sources: list[str] = []
    for directive, sources in directives.items():
        for src in sources:
            if src.startswith("http://"):
                http_sources.append(f"{directive}: {src}")
    if http_sources:
        findings.append(
            {
                "check": "5. Insecure Sources",
                "status": "FAIL",
                "detail": f"Plain HTTP sources allowed: {', '.join(http_sources[:4])}",
                "recommendation": "Upgrade all CSP sources to HTTPS (or 'self').",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Insecure Sources",
                "status": "PASS",
                "detail": "No http:// sources in the policy.",
                "recommendation": "None.",
            }
        )

    # Check 6 — reporting endpoint configured
    if "report-uri" in directives or "report-to" in directives:
        findings.append(
            {
                "check": "6. Violation Reporting",
                "status": "PASS",
                "detail": f"Reporting configured ({'report-uri' if 'report-uri' in directives else 'report-to'}).",
                "recommendation": "Monitor and triage violation reports regularly.",
            }
        )
        metrics["reporting"] = True
    else:
        findings.append(
            {
                "check": "6. Violation Reporting",
                "status": "WARN",
                "detail": "No report-uri/report-to — CSP violations are invisible to you.",
                "recommendation": "Add report-to with a collector (e.g. report-uri.com or your own endpoint).",
            }
        )
        metrics["reporting"] = False

    # Check 7 — same-host drift: 'self' but host is https with strict mixed policy is fine; info only
    findings.append(
        {
            "check": "7. Policy Fingerprint",
            "status": "INFO",
            "detail": f"{len(directives)} directive(s): {', '.join(sorted(directives)[:12])}",
            "recommendation": "None.",
        }
    )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "CSP Deep Analyzer",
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
