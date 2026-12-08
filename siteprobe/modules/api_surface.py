"""API surface reconnaissance — OpenAPI/Swagger docs, GraphQL introspection exposure."""

import logging
from typing import Any
from urllib.parse import urlparse

from config import AuditConfig
from utils.http import HttpClient

OPENAPI_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/swagger.json",
    "/api/openapi.json",
    "/.well-known/openapi.json",
    "/swagger-ui.html",
    "/swagger-ui/",
)
GRAPHQL_PATH = "/graphql"
GRAPHQL_INTROSPECTION_QUERY = {"query": "{ __schema { queryType { name } } }"}
MAX_BODY = 200_000


def _looks_like_openapi(body: str) -> bool:
    text = body.lower()
    return ("openapi" in text or "swagger" in text) and ("paths" in text or "info" in text)


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Probe common API-doc endpoints; report what is exposed (detect, never exploit)."""
    url = config.target_url
    origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"

    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"openapi_endpoints_found": 0, "endpoints": [], "graphql_endpoint": None}

    # Sanity check — if the origin itself is unreachable, fail honestly instead of reporting "no docs found".
    probe_root = await http.get(url)
    if probe_root.response is None:
        logger.error("API surface check failed for %s: %s", url, probe_root.error)
        return {
            "module": "API Surface Recon",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Page Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {probe_root.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": metrics,
        }

    # Check 1 — OpenAPI/Swagger document URLs (GET only, read-only)
    found_docs: list[str] = []
    for path in OPENAPI_PATHS:
        probe = origin + path
        timed = await http.get(probe)
        resp = timed.response
        if resp is None:
            logger.debug("API probe unreachable %s: %s", probe, timed.error)
            continue
        try:
            body = (resp.text or "")[:MAX_BODY]
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            logger.debug("API probe body read failed for %s: %s", probe, exc)
            continue
        if resp.status_code == 200 and _looks_like_openapi(body):
            found_docs.append(probe)
            logger.info("OpenAPI/Swagger document exposed at %s", probe)

    metrics["openapi_endpoints_found"] = len(found_docs)
    metrics["endpoints"] = found_docs

    if found_docs:
        findings.append(
            {
                "check": "1. OpenAPI/Swagger Exposure",
                "status": "WARN",
                "detail": f"{len(found_docs)} API doc endpoint(s) publicly served: {', '.join(found_docs[:4])}",
                "recommendation": "Restrict API documentation to authenticated/internal users or remove it from production.",
            }
        )
    else:
        findings.append(
            {
                "check": "1. OpenAPI/Swagger Exposure",
                "status": "PASS",
                "detail": f"No OpenAPI/Swagger documents found at {len(OPENAPI_PATHS)} common paths.",
                "recommendation": "None.",
            }
        )

    # Check 2 — GraphQL endpoint presence (GET only; read-only UX hint check)
    graphql_url = origin + GRAPHQL_PATH
    graphql_present = False
    timed = await http.get(graphql_url)
    resp = timed.response
    if resp is not None:
        try:
            body = (resp.text or "")[:50_000].lower()
        except Exception:  # noqa: BLE001 — audit modules must never crash
            body = ""
        if resp.status_code == 200 and any(
            hint in body for hint in ("graphql", "graphiql", "__schema", "playground")
        ):
            graphql_present = True
    else:
        logger.debug("GraphQL GET probe unreachable %s: %s", graphql_url, timed.error)
    metrics["graphql_endpoint"] = graphql_url if graphql_present else None

    # Check 3 — GraphQL introspection (only with --active; a POST probe, still non-destructive)
    introspection_open = False
    if getattr(config, "active", False) and graphql_present:
        post_timed = await http.post(graphql_url, json=GRAPHQL_INTROSPECTION_QUERY)
        resp2 = post_timed.response
        if resp2 is not None and resp2.status_code == 200:
            try:
                body = (resp2.text or "")[:50_000]
            except Exception:  # noqa: BLE001 — audit modules must never crash
                body = ""
            if "__schema" in body or "queryType" in body:
                introspection_open = True
        else:
            logger.debug("GraphQL introspection POST failed: %s", post_timed.error)

    if introspection_open:
        findings.append(
            {
                "check": "2. GraphQL Introspection",
                "status": "FAIL",
                "detail": "GraphQL endpoint answers introspection queries publicly — the full schema is enumerable.",
                "recommendation": "Disable introspection in production (or gate behind auth) and add depth/complexity limits.",
            }
        )
    elif graphql_present:
        findings.append(
            {
                "check": "2. GraphQL Endpoint",
                "status": "WARN",
                "detail": "GraphQL endpoint reachable at /graphql — verify introspection is disabled and errors are sanitized.",
                "recommendation": "Disable introspection in production; enforce query depth/alias limits; authenticate everything.",
            }
        )
    else:
        findings.append(
            {
                "check": "2. GraphQL Endpoint",
                "status": "PASS",
                "detail": "No GraphQL endpoint detected at /graphql.",
                "recommendation": "None.",
            }
        )

    # Check 3 — sensitive API route probing is intentionally NOT done (detect, never exploit)
    findings.append(
        {
            "check": "3. Probing Depth Policy",
            "status": "INFO",
            "detail": "SiteProbe only reads publicly documented endpoints; it does not fuzz or mutate.",
            "recommendation": "For deeper API testing use an authenticated DAST scan against a staging environment.",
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
        "module": "API Surface Recon",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
