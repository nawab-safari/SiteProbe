"""Page speed, response time, and caching performance audit module."""

import logging
from typing import Any

from config import AuditConfig
from utils.http import HttpClient


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Measure response time, payload size, compression, and caching headers."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Performance check failed for %s: %s", url, timed.error)
        return {
            "module": "Performance & Speed",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Response Time",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify target URL is reachable.",
                }
            ],
            "metrics": {},
        }

    resp = timed.response
    elapsed_ms = round(timed.elapsed_ms, 1)
    size_bytes = len(resp.content)
    size_kb = round(size_bytes / 1024.0, 2)
    encoding = resp.headers.get("Content-Encoding", "")
    cache_control = resp.headers.get("Cache-Control", "")

    metrics["response_time_ms"] = elapsed_ms
    metrics["payload_size_kb"] = size_kb
    metrics["content_encoding"] = encoding or "none"
    metrics["cache_control"] = cache_control or "none"

    # 1. Response time
    if elapsed_ms <= 500:
        findings.append(
            {
                "check": "Response Time",
                "status": "PASS",
                "detail": f"Fast response: {elapsed_ms} ms.",
                "recommendation": "None.",
            }
        )
    elif elapsed_ms <= 1500:
        findings.append(
            {
                "check": "Response Time",
                "status": "WARN",
                "detail": f"Moderate response time: {elapsed_ms} ms.",
                "recommendation": "Optimize server processing or enable CDN caching.",
            }
        )
    else:
        findings.append(
            {
                "check": "Response Time",
                "status": "FAIL",
                "detail": f"Slow response time: {elapsed_ms} ms.",
                "recommendation": "Investigate backend latency and add caching.",
            }
        )

    # 2. Payload size
    if size_kb <= 500:
        findings.append(
            {
                "check": "HTML Payload Size",
                "status": "PASS",
                "detail": f"Lightweight HTML document: {size_kb} KB.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "HTML Payload Size",
                "status": "WARN",
                "detail": f"Large HTML document: {size_kb} KB.",
                "recommendation": "Minify HTML and defer non-critical inline assets.",
            }
        )

    # 3. Compression
    if encoding.lower() in ("gzip", "br", "deflate", "zstd"):
        findings.append(
            {
                "check": "HTTP Compression",
                "status": "PASS",
                "detail": f"Compression enabled ({encoding}).",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "HTTP Compression",
                "status": "WARN",
                "detail": "No Content-Encoding compression detected.",
                "recommendation": "Enable gzip or Brotli (br) compression.",
            }
        )

    # 4. Cache-Control
    if cache_control:
        findings.append(
            {
                "check": "Cache-Control Header",
                "status": "PASS",
                "detail": f"Cache-Control: {cache_control}",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "Cache-Control Header",
                "status": "WARN",
                "detail": "Missing Cache-Control header.",
                "recommendation": "Configure Cache-Control directives for cacheable resources.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Performance & Speed",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


def _calculate_score(findings: list[dict[str, str]]) -> int:
    if not findings:
        return 0
    points = 0.0
    for f in findings:
        if f["status"] == "PASS":
            points += 1.0
        elif f["status"] == "WARN":
            points += 0.5
    return round((points / len(findings)) * 100)
