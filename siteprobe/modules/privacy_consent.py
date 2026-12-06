"""Privacy & consent signals module — cookies, privacy policy, CMP, tracking."""

import logging
import re
from typing import Any

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

TRACKING_SIGNATURES = {
    "googletagmanager.com": "Google Tag Manager",
    "google-analytics.com": "Google Analytics",
    "gtag(": "Google gtag.js",
    "connect.facebook.net": "Meta Pixel",
    "fbevents.js": "Meta Pixel",
    "analytics.js": "Google Analytics (legacy)",
    "hotjar.com": "Hotjar",
    "segment.com": "Segment",
    "doubleclick.net": "DoubleClick/Ads",
    "ads.linkedin.com": "LinkedIn Insight",
    "snap.licdn.com": "LinkedIn Insight",
    "static.clarity.ms": "Microsoft Clarity",
    "bat.bing.com": "Bing UET",
    "px.ads.linkedin.com": "LinkedIn Insight",
    "mc.yandex.ru": "Yandex Metrica",
}

CMP_SIGNATURES = {
    "onetrust": "OneTrust",
    "cookiebot": "Cookiebot",
    "quantcast": "Quantcast Choice",
    "didomi": "Didomi",
    "consentmanager": "Consent Manager",
    "cookieyes": "CookieYes",
    "trustarc": "TrustArc",
    "termly": "Termly",
    "iubenda": "Iubenda",
    "osano": "Osano",
    "sourcepoint": "Sourcepoint",
}

POLICY_PATTERNS = re.compile(
    r"privacy[\s\-]?policy|datenschutz|politique\s+de\s+confidentialit|"
    r"datenschutzerklärung|informativa\s+privacy|avviso\s+privacy",
    re.IGNORECASE,
)


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Check cookie hygiene, trackers, CMP presence and privacy policy link."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Privacy check failed for %s: %s", url, timed.error)
        return {
            "module": "Privacy & Consent Signals",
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
    html_text = resp.text
    soup = BeautifulSoup(html_text, "lxml")

    # 1. Cookie security flags on Set-Cookie headers
    set_cookies = resp.headers.get_list("set-cookie")
    metrics["set_cookie_count"] = len(set_cookies)
    insecure_names: list[str] = []
    for cookie in set_cookies:
        lowered = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        if "secure" not in lowered:
            insecure_names.append(f"{name} (missing Secure)")
        if "httponly" not in lowered and any(t in name.lower() for t in ("session", "sess", "auth", "token")):
            insecure_names.append(f"{name} (missing HttpOnly)")
        if "samesite" not in lowered:
            insecure_names.append(f"{name} (missing SameSite)")
    if insecure_names:
        findings.append({"check": "1. Cookie Flags", "status": "WARN",
                         "detail": f"{len(insecure_names)} issue(s): {'; '.join(insecure_names[:6])}.",
                         "recommendation": "Set Secure, HttpOnly and SameSite (Lax/Strict) on session/auth/track cookies."})
    elif set_cookies:
        findings.append({"check": "1. Cookie Flags", "status": "PASS",
                         "detail": f"All {len(set_cookies)} cookie(s) carry Secure/SameSite (and HttpOnly where applicable).",
                         "recommendation": "None."})
    else:
        findings.append({"check": "1. Cookie Flags", "status": "INFO",
                         "detail": "No Set-Cookie headers on the initial response.",
                         "recommendation": "None."})

    # 2. Third-party trackers
    detected_trackers: list[str] = []
    lowered_html = html_text.lower()
    for signature, label in TRACKING_SIGNATURES.items():
        if signature.lower() in lowered_html:
            detected_trackers.append(label)
    detected_trackers = sorted(set(detected_trackers))
    metrics["trackers"] = detected_trackers
    if detected_trackers:
        findings.append({"check": "2. Tracking Scripts", "status": "WARN",
                         "detail": f"{len(detected_trackers)} tracker(s) detected: {', '.join(detected_trackers)}.",
                         "recommendation": "Load trackers only after consent; document them in your privacy policy."})
    else:
        findings.append({"check": "2. Tracking Scripts", "status": "PASS",
                         "detail": "No known third-party trackers found in the HTML.",
                         "recommendation": "None."})

    # 3. Consent management platform (CMP)
    detected_cmp = [label for sig, label in CMP_SIGNATURES.items() if sig.lower() in lowered_html]
    metrics["cmp"] = sorted(set(detected_cmp))
    cmp_present = bool(detected_cmp)
    # Also look for common consent-banner class/id patterns
    if not cmp_present:
        for el in soup.find_all(["div", "section", "aside"]):
            attr_blob = " ".join([el.get("id", ""), " ".join(el.get("class") or [])]).lower()
            if any(t in attr_blob for t in ("cookie-consent", "cookie-banner", "cookie-notice", "consent-banner", "gdpr")):
                cmp_present = True
                detected_cmp.append("custom banner")
                break
    if cmp_present:
        findings.append({"check": "3. Consent Banner", "status": "PASS",
                         "detail": f"Consent mechanism detected: {', '.join(sorted(set(detected_cmp)))}.",
                         "recommendation": "Verify consent is obtained BEFORE trackers fire."})
    elif detected_trackers:
        findings.append({"check": "3. Consent Banner", "status": "FAIL",
                         "detail": "Trackers detected with NO consent banner/CMP — non-compliant with GDPR/ePrivacy.",
                         "recommendation": "Deploy a CMP (OneTrust, Cookiebot, …) and gate trackers on consent."})
    else:
        findings.append({"check": "3. Consent Banner", "status": "INFO",
                         "detail": "No CMP detected (and no trackers found — may be intentional).",
                         "recommendation": "If you add trackers later, add consent management first."})

    # 4. Privacy policy link
    policy_href = None
    for a in soup.find_all("a", href=True):
        href = a["href"]
        blob = f"{a.get_text(' ', strip=True)} {href}"
        if POLICY_PATTERNS.search(blob):
            policy_href = href
            break
    metrics["privacy_policy_href"] = policy_href
    if policy_href:
        findings.append({"check": "4. Privacy Policy Link", "status": "PASS",
                         "detail": f"Privacy policy linked: {policy_href[:80]}.",
                         "recommendation": "None."})
    else:
        findings.append({"check": "4. Privacy Policy Link", "status": "FAIL",
                         "detail": "No privacy policy link found on the page.",
                         "recommendation": "Link a privacy policy in the footer of every page (GDPR/CCPA requirement)."})

    # 5. DNT / GPC response support (informational)
    gpc = resp.headers.get("Sec-GPC", "")
    metrics["gpc_response"] = gpc or "absent"
    findings.append(
        {"check": "5. GPC Signal", "status": "INFO",
         "detail": "Server echoes Global Privacy Control handling." if gpc else "No Sec-GPC signal acknowledged (informational only).",
         "recommendation": "Honour the GPC signal where legally required (CCPA/CPRA)."}
    )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Privacy & Consent Signals",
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
