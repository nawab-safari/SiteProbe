"""Technology fingerprinting module — passive stack detection from headers/HTML."""

import logging
import re
from typing import Any

from config import AuditConfig
from utils.http import HttpClient

COOKIE_SIGNATURES = {
    "wordpress_logged_in_": "WordPress",
    "wp-settings": "WordPress",
    "csrftoken": "Django",
    "laravel_session": "Laravel",
    "JSESSIONID": "Java (Servlet)",
    "ASP.NET_SessionId": "ASP.NET",
    "PHPSESSID": "PHP",
    "connect.sid": "Express/Node.js",
    "_shopify_y": "Shopify",
    "wordpress_sec": "WordPress",
}

HTML_PATH_SIGNATURES = [
    (r"/wp-content/|/wp-includes/", "WordPress"),
    (r"/cdn-cgi/", "Cloudflare"),
    (r"/_next/", "Next.js"),
    (r"/__nuxt/", "Nuxt.js"),
    (r"assets/builds/", "Symfony"),
]


def _detect_from_html(html_text: str) -> dict[str, str]:
    detections: dict[str, str] = {}
    match = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", html_text, re.IGNORECASE)
    if not match:
        match = re.search(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']", html_text, re.IGNORECASE)
    if match:
        detections["generator"] = match.group(1).strip()
    generator_lower = detections.get("generator", "").lower()
    if "wordpress" in generator_lower:
        detections["cms"] = "WordPress"
    elif "drupal" in generator_lower:
        detections["cms"] = "Drupal"
    elif "joomla" in generator_lower:
        detections["cms"] = "Joomla"
    elif "shopify" in generator_lower:
        detections["cms"] = "Shopify"
    for pattern, tech in HTML_PATH_SIGNATURES:
        if re.search(pattern, html_text, re.IGNORECASE):
            detections.setdefault("framework", tech)
    comment = re.search(r"<!--\s*(WordPress|Drupal|Joomla|Powered by[^>]*)", html_text, re.IGNORECASE)
    if comment:
        detections.setdefault("html_comment", comment.group(0).strip()[:60])
    return detections


def _version_from(value: str, pattern: str) -> str | None:
    match = re.search(pattern, value, re.IGNORECASE)
    return match.group(1) if match else None


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Fingerprint CMS/framework/server/runtime from headers, cookies and HTML."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Tech fingerprint failed for %s: %s", url, timed.error)
        return {
            "module": "Technology Fingerprint",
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
    headers = resp.headers
    html_text = resp.text

    detections: dict[str, str] = {}

    # Header-based signals
    server = headers.get("Server", "")
    powered_by = headers.get("X-Powered-By", "")
    generator = headers.get("X-Generator", "")
    aspnet = headers.get("X-AspNet-Version") or headers.get("X-AspNetMvc-Version") or ""
    if server:
        detections["server"] = server
    if powered_by:
        detections["x-powered-by"] = powered_by
    if generator:
        detections["x-generator"] = generator
    if aspnet:
        detections["aspnet"] = f"ASP.NET {aspnet}"

    # Cookie-based signals
    set_cookies = resp.headers.get_list("set-cookie")
    cookie_techs: list[str] = []
    jquery_versions: list[str] = []
    for cookie in set_cookies:
        for signature, tech in COOKIE_SIGNATURES.items():
            if cookie.lower().startswith(signature.lower().split("=")[0]) or signature.lower() in cookie.lower():
                cookie_techs.append(tech)
                break
    if cookie_techs:
        detections["cookies"] = ", ".join(sorted(set(cookie_techs)))

    # HTML-based signals
    html_detections = _detect_from_html(html_text)
    detections.update(html_detections)

    # jQuery version disclosure via CDN/script src
    for match in re.finditer(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", html_text, re.IGNORECASE):
        jquery_versions.append(match.group(1))
    if jquery_versions:
        detections["jquery"] = max(set(jquery_versions), key=lambda v: [int(p) for p in v.split(".")])

    metrics["detections"] = detections
    if detections:
        summary = "; ".join(f"{k}: {v}" for k, v in detections.items())
        findings.append({"check": "1. Stack Fingerprint", "status": "INFO",
                         "detail": summary[:400],
                         "recommendation": "Review detected technologies for patch level."})
    else:
        findings.append({"check": "1. Stack Fingerprint", "status": "PASS",
                         "detail": "No technology signatures detected (well-hidden or minimal stack).",
                         "recommendation": "None."})

    # 2. Version leakage in headers
    version_leaks = [v for v in (server, powered_by, aspnet) if v and re.search(r"\d+\.\d+", v)]
    metrics["version_leaks"] = version_leaks
    if version_leaks:
        findings.append({"check": "2. Version Leakage", "status": "WARN",
                         "detail": f"Exact versions exposed: {', '.join(version_leaks)}.",
                         "recommendation": "Strip version tokens from Server/X-Powered-By/X-AspNet-Version headers."})
    else:
        findings.append({"check": "2. Version Leakage", "status": "PASS",
                         "detail": "No detailed version strings in headers.",
                         "recommendation": "None."})

    # 3. Known-outdated components
    outdated: list[str] = []
    jq = detections.get("jquery")
    if jq:
        parts = jq.split(".")
        try:
            major, minor = int(parts[0]), int(parts[1])
            if major < 3 or (major == 3 and minor < 5):
                outdated.append(f"jQuery {jq} (upgrade to >= 3.7)")
        except ValueError:
            pass
    php_version = _version_from(powered_by or "", r"PHP/(\d+\.\d+)")
    if php_version:
        major, minor = (int(x) for x in php_version.split(".")[:2])
        if major < 8 or (major == 8 and minor <= 1):  # PHP <= 8.1 is EOL as of 2026
            outdated.append(f"PHP {php_version} (EOL — upgrade to 8.3+)")
    server_version = _version_from(server or "", r"(?:Apache|nginx|OpenSSL)/(\d+\.\d+)")
    if server_version and (server or "").lower().startswith("apache/2.2"):
        outdated.append(f"{server} (EOL)")

    metrics["outdated"] = outdated
    if outdated:
        findings.append({"check": "3. Known-Outdated Components", "status": "FAIL",
                         "detail": f"Outdated component(s): {'; '.join(outdated)}.",
                         "recommendation": "Upgrade EOL components immediately; track dependencies with a scanner."})
    else:
        findings.append({"check": "3. Known-Outdated Components", "status": "PASS",
                         "detail": "No known-outdated components detected from fingerprint data.",
                         "recommendation": "Verify patch levels with authenticated scanning."})

    # 4. CMS default artifacts
    generator_hit = "generator" in detections or "cms" in detections
    metrics["generator_exposed"] = bool(generator_hit)
    if generator_hit:
        findings.append({"check": "4. Generator Exposure", "status": "WARN",
                         "detail": f"Generator/CMS advertised: {detections.get('generator') or detections.get('cms')}.",
                         "recommendation": "Remove <meta name=\"generator\"> and X-Generator headers."})
    else:
        findings.append({"check": "4. Generator Exposure", "status": "PASS",
                         "detail": "No generator meta/header exposed.",
                         "recommendation": "None."})

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Technology Fingerprint",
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
