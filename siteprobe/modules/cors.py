"""CORS audit module — detects cross-origin resource sharing misconfigurations."""

import logging
from typing import Any

from config import AuditConfig
from utils.http import HttpClient

TEST_ORIGIN = "https://siteprobe-cors-audit.example"
NULL_ORIGIN = "null"


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Check ACAO/ACAC handling and preflight response for the target URL."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    get_headers = {"Origin": TEST_ORIGIN}
    timed = await http.get(url, headers=get_headers)
    resp = timed.response
    if resp is None:
        logger.error("CORS audit failed for %s: %s", url, timed.error)
        return {
            "module": "CORS Audit",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Target Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": metrics,
        }

    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "")
    acam = resp.headers.get("Access-Control-Allow-Methods", "")
    vary = resp.headers.get("Vary", "")
    metrics["acao"] = acao or "absent"
    metrics["acac"] = acac or "absent"
    metrics["acam"] = acam or "absent"

    # 1. Origin reflection / wildcard
    if not acao:
        findings.append(
            {
                "check": "1. ACAO Header",
                "status": "PASS",
                "detail": "No Access-Control-Allow-Origin — cross-origin reads are not permitted.",
                "recommendation": "None.",
            }
        )
    elif acao == "*":
        if acac.lower() == "true":
            findings.append(
                {
                    "check": "1. ACAO Header",
                    "status": "FAIL",
                    "detail": "Access-Control-Allow-Origin: * combined with credentials (invalid but signals dangerous config).",
                    "recommendation": "Never combine wildcard ACAO with Allow-Credentials; use an explicit allow-list.",
                }
            )
        else:
            findings.append(
                {
                    "check": "1. ACAO Header",
                    "status": "WARN",
                    "detail": "Access-Control-Allow-Origin: * — any site may read responses (no credentials).",
                    "recommendation": "Restrict ACAO to trusted origins if the response is not meant to be public.",
                }
            )
    elif acao == TEST_ORIGIN:
        sev = "FAIL" if acac.lower() == "true" else "WARN"
        findings.append(
            {
                "check": "1. ACAO Header",
                "status": sev,
                "detail": f"Arbitrary Origin reflected in ACAO ({TEST_ORIGIN!r}){' with credentials' if acac.lower() == 'true' else ''} — cross-origin data theft possible.",
                "recommendation": "Reflect only an explicit allow-list of origins; never reflect arbitrary Origin.",
            }
        )
    else:
        # Explicit non-matching origin echoed value — likely an allow-list containing our fake origin? Treat unknown as WARN.
        findings.append(
            {
                "check": "1. ACAO Header",
                "status": "PASS" if acao.lower() != TEST_ORIGIN.lower() else "WARN",
                "detail": f"ACAO pinned to {acao!r} — not a wildcard/reflection of the test origin.",
                "recommendation": "Verify ACAO only contains origins you trust.",
            }
        )

    # 2. Credentials with wildcard/reflection
    if acac.lower() == "true" and acao in ("*", TEST_ORIGIN):
        findings.append(
            {
                "check": "2. Credentials + ACAO",
                "status": "FAIL",
                "detail": "Allow-Credentials: true with wildcard/reflected origin.",
                "recommendation": "Disable credentials for cross-origin requests or pin a single trusted origin.",
            }
        )
    else:
        findings.append(
            {
                "check": "2. Credentials + ACAO",
                "status": "PASS",
                "detail": "Allow-Credentials not combined with a permissive ACAO.",
                "recommendation": "None.",
            }
        )

    # 3. Null origin handling
    null_timed = await http.get(url, headers={"Origin": NULL_ORIGIN})
    null_acao = null_timed.response.headers.get("Access-Control-Allow-Origin", "") if null_timed.response else ""
    metrics["null_acao"] = null_acao or "absent"
    if null_acao == "null":
        findings.append(
            {
                "check": "3. Null Origin",
                "status": "FAIL",
                "detail": "Server accepts the 'null' Origin — any sandboxed iframe can read responses.",
                "recommendation": "Never allow Origin: null unless you specifically trust sandboxed documents.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. Null Origin",
                "status": "PASS",
                "detail": "Null origin is not reflected/allowed.",
                "recommendation": "None.",
            }
        )

    # 4. Preflight (OPTIONS) response
    preflight_headers = {
        "Origin": TEST_ORIGIN,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type, authorization",
    }
    # HttpClient has no options(); issue the preflight through the shared client.
    try:
        preflight_resp = await http.client.request(
            "OPTIONS",
            url,
            headers=preflight_headers,
        )
        preflight_acao = preflight_resp.headers.get("Access-Control-Allow-Origin", "")
        preflight_methods = preflight_resp.headers.get("Access-Control-Allow-Methods", "")
        metrics["preflight_acao"] = preflight_acao or "absent"
        metrics["preflight_methods"] = preflight_methods or "absent"
        if preflight_resp.status_code == 204 or preflight_resp.status_code == 200:
            if preflight_acao == TEST_ORIGIN or preflight_acao == "*":
                risky = any(m.strip().upper() in ("PUT", "DELETE", "PATCH") for m in preflight_methods.split(","))
                findings.append(
                    {
                        "check": "4. Preflight (OPTIONS)",
                        "status": "WARN" if risky else "INFO",
                        "detail": f"Preflight allows origin {preflight_acao!r}; methods: {preflight_methods or 'not specified'}.",
                        "recommendation": "Allow only the exact origins/methods your frontend needs.",
                    }
                )
            else:
                findings.append(
                    {
                        "check": "4. Preflight (OPTIONS)",
                        "status": "PASS",
                        "detail": f"Preflight does not allow the test origin (ACAO: {preflight_acao or 'absent'}).",
                        "recommendation": "None.",
                    }
                )
        else:
            findings.append(
                {
                    "check": "4. Preflight (OPTIONS)",
                    "status": "PASS",
                    "detail": f"Preflight returned HTTP {preflight_resp.status_code} — CORS preflight not satisfied.",
                    "recommendation": "None.",
                }
            )
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.debug("CORS preflight request failed: %s", exc)
        metrics["preflight_acao"] = "unavailable"
        findings.append(
            {
                "check": "4. Preflight (OPTIONS)",
                "status": "INFO",
                "detail": f"OPTIONS request failed: {exc}",
                "recommendation": "Ensure the server handles OPTIONS for API endpoints.",
            }
        )

    # 5. Vary: Origin
    if acao and "origin" not in vary.lower():
        findings.append(
            {
                "check": "5. Vary: Origin",
                "status": "WARN",
                "detail": f"ACAO present but Vary does not include 'Origin' (Vary: {vary or 'absent'}) — cache may serve stale CORS headers.",
                "recommendation": "Add 'Vary: Origin' whenever ACAO is computed per-origin.",
            }
        )
    else:
        findings.append(
            {
                "check": "5. Vary: Origin",
                "status": "PASS",
                "detail": "Vary correctly includes Origin when ACAO is dynamic (or ACAO is absent).",
                "recommendation": "None.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "CORS Audit",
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
