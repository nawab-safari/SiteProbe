"""HTTP security headers audit module (securityheaders.com style)."""

import logging
import re
from typing import Any

from config import AuditConfig
from utils.http import HttpClient


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit critical HTTP security headers and information leakage headers."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Headers check failed for %s: %s", url, timed.error)
        return {
            "module": "HTTP Security Headers",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Header Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify target URL is reachable.",
                }
            ],
            "metrics": {"grade": "F"},
        }

    headers = timed.response.headers

    # 1. Content-Security-Policy (no unsafe-inline / unsafe-eval)
    csp = headers.get("Content-Security-Policy", "")
    if not csp:
        findings.append(
            _finding(
                "1. Content-Security-Policy",
                "FAIL",
                "HIGH",
                "Missing",
                "Present without unsafe-inline/unsafe-eval",
                "Add a strict Content-Security-Policy header.",
            )
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(
            _finding(
                "1. Content-Security-Policy",
                "WARN",
                "MEDIUM",
                csp[:60],
                "No 'unsafe-inline' or 'unsafe-eval'",
                "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.",
            )
        )
    else:
        findings.append(
            _finding(
                "1. Content-Security-Policy",
                "PASS",
                "NONE",
                csp[:60],
                "Present without unsafe-inline/unsafe-eval",
                "None.",
            )
        )

    # 2. X-Frame-Options (DENY or SAMEORIGIN)
    xfo = headers.get("X-Frame-Options", "")
    if xfo.upper() in ("DENY", "SAMEORIGIN"):
        findings.append(
            _finding(
                "2. X-Frame-Options",
                "PASS",
                "NONE",
                xfo,
                "DENY or SAMEORIGIN",
                "None.",
            )
        )
    else:
        findings.append(
            _finding(
                "2. X-Frame-Options",
                "FAIL" if not xfo else "WARN",
                "MEDIUM",
                xfo or "Missing",
                "DENY or SAMEORIGIN",
                "Set X-Frame-Options: DENY (or SAMEORIGIN).",
            )
        )

    # 3. X-Content-Type-Options (nosniff)
    xcto = headers.get("X-Content-Type-Options", "")
    if xcto.lower() == "nosniff":
        findings.append(
            _finding(
                "3. X-Content-Type-Options",
                "PASS",
                "NONE",
                xcto,
                "nosniff",
                "None.",
            )
        )
    else:
        findings.append(
            _finding(
                "3. X-Content-Type-Options",
                "FAIL" if not xcto else "WARN",
                "MEDIUM",
                xcto or "Missing",
                "nosniff",
                "Set X-Content-Type-Options: nosniff.",
            )
        )

    # 4. Referrer-Policy (strict-origin or no-referrer)
    rp = headers.get("Referrer-Policy", "")
    rp_ok = any(
        tok in rp.lower()
        for tok in ("no-referrer", "strict-origin", "same-origin")
    )
    if rp and rp_ok:
        findings.append(
            _finding(
                "4. Referrer-Policy",
                "PASS",
                "NONE",
                rp,
                "strict-origin-when-cross-origin or no-referrer",
                "None.",
            )
        )
    else:
        findings.append(
            _finding(
                "4. Referrer-Policy",
                "WARN",
                "LOW",
                rp or "Missing",
                "strict-origin-when-cross-origin or no-referrer",
                "Set Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )

    # 5. Permissions-Policy (camera, microphone, geolocation restricted)
    pp = headers.get("Permissions-Policy", "")
    pp_lower = pp.lower()
    pp_ok = all(
        re.search(rf"{feat}\s*=\s*\(\s*\)", pp_lower) for feat in ("camera", "microphone", "geolocation")
    )
    if pp and pp_ok:
        findings.append(
            _finding(
                "5. Permissions-Policy",
                "PASS",
                "NONE",
                pp[:60],
                "camera=(), microphone=(), geolocation=()",
                "None.",
            )
        )
    else:
        findings.append(
            _finding(
                "5. Permissions-Policy",
                "WARN",
                "LOW",
                pp[:60] if pp else "Missing",
                "camera=(), microphone=(), geolocation=()",
                "Restrict camera, microphone, and geolocation in Permissions-Policy.",
            )
        )

    # 6. Strict-Transport-Security (max-age>=31536000, includeSubDomains, preload)
    hsts = headers.get("Strict-Transport-Security", "")
    hsts_lower = hsts.lower()
    max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts_lower)
    max_age = int(max_age_match.group(1)) if max_age_match else None
    hsts_strong = (
        max_age is not None
        and max_age >= 31536000
        and "includesubdomains" in hsts_lower
        and "preload" in hsts_lower
    )
    if hsts and hsts_strong:
        findings.append(
            _finding(
                "6. Strict-Transport-Security",
                "PASS",
                "NONE",
                hsts[:60],
                "max-age>=31536000; includeSubDomains; preload",
                "None.",
            )
        )
    elif hsts:
        problems: list[str] = []
        if max_age is None:
            problems.append("missing max-age")
        elif max_age < 31536000:
            problems.append(f"weak max-age={max_age} (< 31536000)")
        if "includesubdomains" not in hsts_lower:
            problems.append("missing includeSubDomains")
        if "preload" not in hsts_lower:
            problems.append("missing preload")
        findings.append(
            _finding(
                "6. Strict-Transport-Security",
                "WARN",
                "MEDIUM",
                f"{hsts[:60]} ({', '.join(problems)})",
                "max-age>=31536000; includeSubDomains; preload",
                "Set a strong HSTS: max-age=31536000; includeSubDomains; preload.",
            )
        )
    else:
        findings.append(
            _finding(
                "6. Strict-Transport-Security",
                "FAIL",
                "HIGH",
                "Missing",
                "max-age=31536000; includeSubDomains; preload",
                "Enable HSTS with includeSubDomains and preload.",
            )
        )

    # 7. Cross-Origin-Resource-Policy (CORP)
    corp = headers.get("Cross-Origin-Resource-Policy", "")
    findings.append(
        _finding(
            "7. Cross-Origin-Resource-Policy",
            "PASS" if corp else "WARN",
            "NONE" if corp else "LOW",
            corp or "Missing",
            "same-origin or same-site",
            "None." if corp else "Set Cross-Origin-Resource-Policy: same-origin.",
        )
    )

    # 8. Cross-Origin-Opener-Policy (COOP)
    coop = headers.get("Cross-Origin-Opener-Policy", "")
    findings.append(
        _finding(
            "8. Cross-Origin-Opener-Policy",
            "PASS" if coop else "WARN",
            "NONE" if coop else "LOW",
            coop or "Missing",
            "same-origin",
            "None." if coop else "Set Cross-Origin-Opener-Policy: same-origin.",
        )
    )

    # 9. Cross-Origin-Embedder-Policy (COEP)
    coep = headers.get("Cross-Origin-Embedder-Policy", "")
    findings.append(
        _finding(
            "9. Cross-Origin-Embedder-Policy",
            "PASS" if coep else "WARN",
            "NONE" if coep else "LOW",
            coep or "Missing",
            "require-corp",
            "None." if coep else "Set Cross-Origin-Embedder-Policy: require-corp.",
        )
    )

    # Information leakage headers (verify ABSENT)
    for idx, leak_hdr in enumerate(("Server", "X-Powered-By", "X-AspNet-Version"), start=10):
        val = headers.get(leak_hdr, "")
        if val:
            findings.append(
                _finding(
                    f"{idx}. {leak_hdr} (Leakage)",
                    "WARN",
                    "LOW",
                    val,
                    "Absent",
                    f"Remove or obfuscate the {leak_hdr} header.",
                )
            )
        else:
            findings.append(
                _finding(
                    f"{idx}. {leak_hdr} (Leakage)",
                    "PASS",
                    "NONE",
                    "Absent",
                    "Absent",
                    "None.",
                )
            )

    score = _calculate_score(findings)
    grade = _grade(score)
    metrics["grade"] = grade
    metrics["score"] = score
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": f"HTTP Security Headers (Grade {grade})",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


def _finding(
    check: str,
    status: str,
    severity: str,
    current: str,
    expected: str,
    recommendation: str,
) -> dict[str, str]:
    return {
        "check": check,
        "status": status,
        "severity": severity,
        "detail": f"Current: {current} | Expected: {expected} (Severity: {severity})",
        "recommendation": recommendation,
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
