"""Transport-layer audit — HTTP version negotiation, Alt-Svc (HTTP/3), Server-Timing."""

import logging
import re
from typing import Any
from urllib.parse import urlparse

from config import AuditConfig
from utils.http import HttpClient

ALT_SVC_H3_RE = re.compile(r'h3[a-z0-9-]*\s*=', re.IGNORECASE)


def _server_version_disclosure(server: str) -> bool:
    """True if the Server header leaks a version number (e.g. Apache/2.4.41)."""
    if not server:
        return False
    return bool(re.search(r"/[0-9]+\.[0-9]+", server))


async def _probe_http2(config: AuditConfig, url: str, logger: logging.Logger) -> tuple[str | None, str | None]:
    """Try ALPN h2 negotiation if the optional 'h2' package is available."""
    try:
        import h2  # noqa: F401
    except ImportError:
        return None, "h2 package not installed — install httpx[http2] to enable HTTP/2 probing"

    import httpx

    try:
        async with httpx.AsyncClient(
            http2=True,
            timeout=httpx.Timeout(min(config.timeout, 15)),
            verify=config.verify_ssl,
            follow_redirects=False,
            headers=config.headers,
        ) as client:
            resp = await client.get(url)
            return getattr(resp, "http_version", None), None
    except Exception as exc:  # connection/ALPN failure — treat as "not negotiated", never crash  # noqa: BLE001 — audit modules must never crash
        logger.debug("HTTP/2 probe failed for %s: %s", url, exc)
        return None, str(exc)


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit transport security and modern-protocol readiness."""
    url = config.target_url
    scheme = urlparse(url).scheme or "https"

    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {
        "scheme": scheme,
        "negotiated_protocol": None,
        "http2_supported": None,
        "alt_svc": None,
        "h3_advertised": False,
    }

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Transport check failed for %s: %s", url, timed.error)
        return {
            "module": "Transport & Protocols",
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

    resp = timed.response
    try:
        negotiated = getattr(resp, "http_version", None) or "HTTP/1.1"
    except Exception:  # noqa: BLE001 — audit modules must never crash
        negotiated = "HTTP/1.1"
    metrics["negotiated_protocol"] = negotiated

    if scheme != "https":
        findings.append(
            {
                "check": "1. TLS Required",
                "status": "FAIL",
                "detail": "Target is not HTTPS — transport audit assumes TLS.",
                "recommendation": "Serve the site exclusively over HTTPS with a valid certificate.",
            }
        )
    else:
        findings.append(
            {
                "check": "1. TLS Required",
                "status": "PASS",
                "detail": "Target uses HTTPS.",
                "recommendation": "None.",
            }
        )

    # Check 2 — negotiated HTTP version
    h2_version, h2_error = await _probe_http2(config, url, logger)
    metrics["http2_supported"] = h2_version if h2_version else None

    if h2_version and "2" in h2_version:
        findings.append(
            {
                "check": "2. HTTP/2 Support",
                "status": "PASS",
                "detail": f"HTTP/2 negotiated via ALPN ({h2_version}).",
                "recommendation": "None.",
            }
        )
    elif h2_error and "httpx[http2]" in h2_error:
        findings.append(
            {
                "check": "2. HTTP/2 Support",
                "status": "INFO",
                "detail": "HTTP/2 probing unavailable — optional 'h2' package not installed.",
                "recommendation": "Install httpx[http2] to verify h2 ALPN negotiation.",
            }
        )
    else:
        findings.append(
            {
                "check": "2. HTTP/2 Support",
                "status": "WARN",
                "detail": f"HTTP/2 not negotiated (main client: {negotiated}){' — ALPN probe: ' + h2_error if h2_error else ''}.",
                "recommendation": "Enable HTTP/2 in your front-end server or CDN (usually a single config line) — it cuts latency via multiplexing.",
            }
        )

    # Check 3 — Alt-Svc advertisement for HTTP/3
    alt_svc = (resp.headers.get("alt-svc") or "").strip()
    metrics["alt_svc"] = alt_svc or None
    h3_advertised = bool(ALT_SVC_H3_RE.search(alt_svc)) if alt_svc else False
    metrics["h3_advertised"] = h3_advertised
    if h3_advertised:
        ma_match = re.search(r"ma=(\d+)", alt_svc)
        ma = int(ma_match.group(1)) if ma_match else 0
        findings.append(
            {
                "check": "3. HTTP/3 (Alt-Svc) Advertisement",
                "status": "PASS",
                "detail": f"Alt-Svc advertises HTTP/3 (ma={ma}). Note: advertisement ≠ proof of QUIC reachability.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. HTTP/3 (Alt-Svc) Advertisement",
                "status": "INFO",
                "detail": "No HTTP/3 advertisement in Alt-Svc (or header absent) — HTTP/2+ is sufficient for most sites.",
                "recommendation": "If on a CDN, enabling HTTP/3 is typically one toggle. Verify with curl --http3.",
            }
        )

    # Check 4 — Server version disclosure
    server = (resp.headers.get("server") or "").strip()
    metrics["server"] = server or None
    if _server_version_disclosure(server):
        findings.append(
            {
                "check": "4. Server Version Disclosure",
                "status": "WARN",
                "detail": f"Server header leaks a version: '{server}'.",
                "recommendation": "Strip or genericize the Server header (e.g. 'cloudflare') — it aids attackers' fingerprinting.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. Server Version Disclosure",
                "status": "PASS",
                "detail": f"Server header carries no version: '{server or '(absent)'}'.",
                "recommendation": "None.",
            }
        )

    # Check 5 — Server-Timing exposure (internal timing leakage)
    server_timing = (resp.headers.get("server-timing") or "").strip()
    if server_timing:
        findings.append(
            {
                "check": "5. Server-Timing Header",
                "status": "WARN",
                "detail": f"Server-Timing present: '{server_timing[:120]}' — exposes internal backend timings/components.",
                "recommendation": "Emit Server-Timing only for authenticated/diagnostic traffic, not public responses.",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Server-Timing Header",
                "status": "PASS",
                "detail": "No Server-Timing header leaked.",
                "recommendation": "None.",
            }
        )

    return _finish(findings, metrics)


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
        "module": "Transport & Protocols",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
