"""Deep cookie & session security audit across the target origin."""

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

MAX_PAGES = 6          # main page + up to 5 same-origin links
AUTH_COOKIE_HINTS = ("session", "sess", "token", "auth", "login", "sid", "jwt", "csrf")


def _parse_set_cookie(header_value: str) -> dict[str, str]:
    parts = [p.strip() for p in header_value.split(";") if p.strip()]
    attrs: dict[str, str] = {}
    if not parts:
        return attrs
    name_value = parts[0]
    if "=" in name_value:
        name, value = name_value.split("=", 1)
        attrs["name"] = name.strip()
        attrs["value"] = value  # kept in-memory only, never reported
    else:
        attrs["name"] = name_value.strip()
        attrs["value"] = ""
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[part.strip().lower()] = "true"
    return attrs


def _same_site(cookie: dict[str, str]) -> str:
    return (cookie.get("samesite") or "").lower() or "unspecified"


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit Set-Cookie attributes on the target and a few same-origin pages."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"cookies_seen": 0, "pages_audited": 0}

    main = await http.get(url)
    responses: list[tuple[str, Any]] = []
    if main.response is not None:
        responses.append((url, main.response))
        try:
            soup = BeautifulSoup(main.response.content, "lxml")
            base_host = (urlparse(url).hostname or "").lower()
            seen: set[str] = {url}
            for anchor in soup.find_all("a", href=True):
                if len(responses) >= MAX_PAGES:
                    break
                target = urljoin(url, anchor["href"].strip())
                parsed = urlparse(target)
                if (
                    parsed.scheme in ("http", "https")
                    and (parsed.hostname or "").lower() == base_host
                    and parsed.fragment == ""
                    and target not in seen
                ):
                    seen.add(target)
                    sub = await http.get(target)
                    if sub.response is not None:
                        responses.append((target, sub.response))
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            logger.debug("Cookie crawl link-walk failed: %s", exc)

    if not responses:
        return {
            "module": "Cookie & Session Security",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Page Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {main.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": metrics,
        }

    metrics["pages_audited"] = len(responses)

    cookies: list[dict[str, Any]] = []
    for page_url, resp in responses:
        raw_list = resp.headers.get_list("Set-Cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("Set-Cookie", "")]
        for raw in raw_list:
            parsed = _parse_set_cookie(raw)
            if parsed.get("name"):
                parsed["page"] = page_url
                cookies.append(parsed)

    metrics["cookies_seen"] = len(cookies)

    if not cookies:
        findings.append(
            {
                "check": "1. Cookies Set",
                "status": "INFO",
                "detail": f"No Set-Cookie headers on {len(responses)} audited page(s).",
                "recommendation": "None.",
            }
        )
        return _finish(findings, metrics)

    total = len(cookies)
    secure = sum(1 for c in cookies if "secure" in c)
    httponly = sum(1 for c in cookies if "httponly" in c)
    samesite_ok = sum(1 for c in cookies if _same_site(c) in ("lax", "strict"))
    samesite_none = [c for c in cookies if _same_site(c) == "none"]
    too_broad_domain = [c for c in cookies if (c.get("domain") or "").startswith(".")]
    prefixed = [c for c in cookies if c["name"].lower().startswith(("__host-", "__secure-"))]
    auth_cookies = [c for c in cookies if any(h in c["name"].lower() for h in AUTH_COOKIE_HINTS)]
    auth_insecure = [c for c in auth_cookies if "httponly" not in c or "secure" not in c]

    def pct(n: int) -> float:
        return round(100 * n / total, 1)

    metrics["secure_pct"] = pct(secure)
    metrics["httponly_pct"] = pct(httponly)
    metrics["samesite_lax_or_strict_pct"] = pct(samesite_ok)
    metrics["samesite_none"] = len(samesite_none)
    metrics["broad_domain_cookies"] = len(too_broad_domain)
    metrics["auth_cookies"] = len(auth_cookies)
    metrics["prefixed_cookies"] = len(prefixed)

    # Check 1 — Secure flag coverage
    findings.append(
        _coverage_finding(
            "1. Secure Flag Coverage",
            secure,
            total,
            "Set Secure on every cookie so it is never sent over HTTP.",
        )
    )
    # Check 2 — HttpOnly flag coverage
    findings.append(
        _coverage_finding(
            "2. HttpOnly Flag Coverage",
            httponly,
            total,
            "Set HttpOnly on session/auth cookies to block JS theft (XSS exfiltration).",
        )
    )
    # Check 3 — SameSite
    findings.append(
        _coverage_finding(
            "3. SameSite=Lax/Strict Coverage",
            samesite_ok,
            total,
            "Set SameSite=Lax (or Strict) — mitigates CSRF. Use None only with Secure for cross-site needs.",
        )
    )
    # Check 4 — SameSite=None must carry Secure
    none_without_secure = [c for c in samesite_none if "secure" not in c]
    if samesite_none:
        if none_without_secure:
            findings.append(
                {
                    "check": "4. SameSite=None Requires Secure",
                    "status": "FAIL",
                    "detail": f"{len(none_without_secure)} cookie(s) set SameSite=None WITHOUT Secure — modern browsers reject or downgrade them.",
                    "recommendation": "Pair SameSite=None with Secure on every cookie.",
                }
            )
        else:
            findings.append(
                {
                    "check": "4. SameSite=None Requires Secure",
                    "status": "PASS",
                    "detail": f"{len(samesite_none)} SameSite=None cookie(s) all carry Secure.",
                    "recommendation": "None.",
                }
            )
    else:
        findings.append(
            {
                "check": "4. SameSite=None Requires Secure",
                "status": "PASS",
                "detail": "No SameSite=None cookies.",
                "recommendation": "None.",
            }
        )
    # Check 5 — auth-looking cookies must be hardened
    if auth_cookies:
        if auth_insecure:
            findings.append(
                {
                    "check": "5. Session/Auth Cookie Hardening",
                    "status": "FAIL",
                    "detail": f"{len(auth_insecure)}/{len(auth_cookies)} auth-like cookie(s) missing Secure and/or HttpOnly: {', '.join(c['name'] for c in auth_insecure[:5])}",
                    "recommendation": "Name session cookies __Host-session, set Secure + HttpOnly + SameSite=Lax.",
                }
            )
        else:
            findings.append(
                {
                    "check": "5. Session/Auth Cookie Hardening",
                    "status": "PASS",
                    "detail": f"All {len(auth_cookies)} auth-like cookie(s) carry Secure + HttpOnly.",
                    "recommendation": "None.",
                }
            )
    else:
        findings.append(
            {
                "check": "5. Session/Auth Cookie Hardening",
                "status": "INFO",
                "detail": "No auth/session-like cookies detected.",
                "recommendation": "None.",
            }
        )
    # Check 6 — Domain= scope too broad
    if too_broad_domain:
        findings.append(
            {
                "check": "6. Cookie Domain Scope",
                "status": "WARN",
                "detail": f"{len(too_broad_domain)} cookie(s) set Domain=.example (leading dot) — shared with all subdomains.",
                "recommendation": "Prefer host-only cookies (omit Domain=); scope Domain= only when subdomain sharing is needed.",
            }
        )
    else:
        findings.append(
            {
                "check": "6. Cookie Domain Scope",
                "status": "PASS",
                "detail": "No overly-broad Domain= attributes detected.",
                "recommendation": "None.",
            }
        )
    # Check 7 — __Host-/__Secure- prefix usage
    if auth_cookies and not prefixed:
        findings.append(
            {
                "check": "7. Cookie Name Prefixes",
                "status": "WARN",
                "detail": "Auth cookies without __Host-/__Secure- prefix.",
                "recommendation": "Prefix session cookies with __Host- (implies Secure + Path=/ + no Domain) for defense in depth.",
            }
        )
    else:
        findings.append(
            {
                "check": "7. Cookie Name Prefixes",
                "status": "PASS",
                "detail": f"{len(prefixed)} prefixed cookie(s) in use.",
                "recommendation": "None.",
            }
        )

    return _finish(findings, metrics)


def _coverage_finding(check: str, ok: int, total: int, advice: str) -> dict[str, str]:
    pct = round(100 * ok / total, 1)
    if pct >= 90:
        status = "PASS"
        detail = f"{ok}/{total} ({pct}%) cookies hardened."
    elif pct >= 50:
        status = "WARN"
        detail = f"Only {ok}/{total} ({pct}%) cookies hardened."
    else:
        status = "FAIL"
        detail = f"Only {ok}/{total} ({pct}%) cookies hardened."
    return {"check": check, "status": status, "detail": detail, "recommendation": advice}


def _finish(findings: list[dict[str, str]], metrics: dict[str, Any]) -> dict[str, Any]:
    scored = [f for f in findings if f["status"] != "INFO"]
    if not scored:
        score = 100
        status = "PASS"
    else:
        points = sum(1.0 if f["status"] == "PASS" else 0.5 if f["status"] == "WARN" else 0.0 for f in scored)
        score = round((points / len(scored)) * 100)
        status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Cookie & Session Security",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
