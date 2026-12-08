"""security.txt (RFC 9116) deep validation."""

import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from config import AuditConfig
from utils.http import HttpClient

KNOWN_FIELDS = {
    "contact",
    "expires",
    "encryption",
    "acknowledgments",
    "preferred-languages",
    "canonical",
    "policy",
    "hiring",
    "csaf",
}
FIELD_RE = re.compile(r"^([A-Za-z][A-Za-z-]*)\s*:\s*(.+)$")


def _parse_security_txt(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Return (fields, comments_or_unknown); tolerate CRLF and blank noise."""
    fields: list[tuple[str, str]] = []
    noise: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-----")):
            continue
        match = FIELD_RE.match(line)
        if match:
            fields.append((match.group(1).strip().lower(), match.group(2).strip()))
        else:
            noise.append(line[:120])
    return fields, noise


def _parse_expires(value: str) -> datetime | None:
    candidate = value.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            parsed = datetime.strptime(candidate, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        return None


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Fetch and deeply validate /.well-known/security.txt (RFC 9116)."""
    url = config.target_url
    origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    well_known = origin + "/.well-known/security.txt"
    legacy = origin + "/security.txt"

    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"found_at": None, "signed": False}

    resp = await http.get(well_known)
    body_text = ""
    content_type = ""
    source_url = well_known
    net_errors = 0
    if resp.response is not None and resp.response.status_code == 200 and "<" not in (resp.response.text or "")[:16]:
        body_text = resp.response.text
        content_type = resp.response.headers.get("content-type", "")
        metrics["found_at"] = well_known
    else:
        if resp.response is None:
            net_errors += 1
        legacy_resp = await http.get(legacy)
        if legacy_resp.response is not None and legacy_resp.response.status_code == 200:
            body_text = legacy_resp.response.text
            content_type = legacy_resp.response.headers.get("content-type", "")
            source_url = legacy
            metrics["found_at"] = legacy
        elif legacy_resp.response is None:
            net_errors += 1

    if not body_text:
        logger.debug("security.txt missing for %s (net errors: %d)", origin, net_errors)
        if net_errors >= 2:
            findings.append(
                {
                    "check": "1. security.txt Present",
                    "status": "FAIL",
                    "detail": "Origin unreachable — could not fetch security.txt (network/DNS/TLS failure).",
                    "recommendation": "Verify the target is reachable and serving HTTPS.",
                }
            )
        else:
            findings.append(
                {
                    "check": "1. security.txt Present",
                    "status": "FAIL",
                    "detail": "No security.txt at /.well-known/security.txt (or legacy /security.txt).",
                    "recommendation": "Publish one per RFC 9116 with Contact and Expires — it tells researchers how to report vulnerabilities.",
                }
            )
        return _finish(findings, metrics)

    findings.append(
        {
            "check": "1. security.txt Present",
            "status": "PASS" if source_url == well_known else "WARN",
            "detail": f"Found at {source_url}{' (legacy path — prefer /.well-known/security.txt)' if source_url == legacy else ''}.",
            "recommendation": "Serve at /.well-known/security.txt only.",
        }
    )

    fields, _noise = _parse_security_txt(body_text)
    field_map: dict[str, list[str]] = {}
    for name, value in fields:
        field_map.setdefault(name, []).append(value)

    # Check 2 — Content-Type should be text/plain
    if "text/plain" in content_type.lower():
        findings.append(
            {
                "check": "2. Content-Type",
                "status": "PASS",
                "detail": f"Served as {content_type.split(';')[0].strip()}",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "2. Content-Type",
                "status": "WARN",
                "detail": f"Content-Type is '{content_type or 'unknown'}' — RFC 9116 requires text/plain.",
                "recommendation": "Serve with Content-Type: text/plain; charset=utf-8.",
            }
        )

    # Check 3 — Contact present and well-formed
    contacts = field_map.get("contact", [])
    if not contacts:
        findings.append(
            {
                "check": "3. Contact Field",
                "status": "FAIL",
                "detail": "No Contact field — researchers have no way to reach you.",
                "recommendation": "Add Contact: mailto:security@example.com (or https: URL).",
            }
        )
    else:
        bad = [c for c in contacts if not re.match(r"^(mailto:|https?://|tel:)", c, re.IGNORECASE)]
        if bad:
            findings.append(
                {
                    "check": "3. Contact Field",
                    "status": "WARN",
                    "detail": f"Contact value(s) not a URI: {', '.join(bad[:3])}",
                    "recommendation": "Use mailto:, https://, or tel: URIs.",
                }
            )
        else:
            findings.append(
                {
                    "check": "3. Contact Field",
                    "status": "PASS",
                    "detail": f"{len(contacts)} contact URI(s) declared.",
                    "recommendation": "None.",
                }
            )
    metrics["contacts"] = len(contacts)

    # Check 4 — Expires present, valid, in the future
    expires_values = field_map.get("expires", [])
    expires_dt = _parse_expires(expires_values[0]) if expires_values else None
    if not expires_values:
        findings.append(
            {
                "check": "4. Expires Field",
                "status": "FAIL",
                "detail": "No Expires field — RFC 9116 requires it.",
                "recommendation": "Add Expires: <ISO-8601 date ≤ 1 year in the future>.",
            }
        )
    elif expires_dt is None:
        findings.append(
            {
                "check": "4. Expires Field",
                "status": "FAIL",
                "detail": f"Expires '{expires_values[0]}' is not a valid ISO-8601 date.",
                "recommendation": "Use the format 2027-06-30T00:00:00Z.",
            }
        )
    else:
        days_left = (expires_dt - datetime.now(UTC)).days
        metrics["expires_in_days"] = days_left
        if days_left < 0:
            findings.append(
                {
                    "check": "4. Expires Field",
                    "status": "FAIL",
                    "detail": f"security.txt EXPIRED {abs(days_left)} day(s) ago ({expires_dt.date().isoformat()}).",
                    "recommendation": "Refresh Expires — stale files signal neglected security processes.",
                }
            )
        elif days_left < 30:
            findings.append(
                {
                    "check": "4. Expires Field",
                    "status": "WARN",
                    "detail": f"security.txt expires in {days_left} day(s).",
                    "recommendation": "Renew soon and set a calendar reminder.",
                }
            )
        else:
            findings.append(
                {
                    "check": "4. Expires Field",
                    "status": "PASS",
                    "detail": f"Expires {expires_dt.date().isoformat()} ({days_left} day(s) left).",
                    "recommendation": "None.",
                }
            )

    # Check 5 — Canonical should match served URL
    canonicals = field_map.get("canonical", [])
    if canonicals:
        if any(source_url == c.rstrip("/") for c in canonicals):
            findings.append(
                {
                    "check": "5. Canonical Match",
                    "status": "PASS",
                    "detail": "Canonical URL matches the serving location.",
                    "recommendation": "None.",
                }
            )
        else:
            findings.append(
                {
                    "check": "5. Canonical Match",
                    "status": "WARN",
                    "detail": f"Canonical ({', '.join(canonicals[:2])}) does not match {source_url}.",
                    "recommendation": "Set Canonical to the exact URL of the served file.",
                }
            )
    else:
        findings.append(
            {
                "check": "5. Canonical Match",
                "status": "INFO",
                "detail": "No Canonical field declared.",
                "recommendation": "Add Canonical: pointing at the served file to aid mirrors.",
            }
        )

    # Check 6 — OpenPGP signature block present?
    metrics["signed"] = "BEGIN PGP SIGNATURE" in body_text.upper()
    findings.append(
        {
            "check": "6. PGP Signature",
            "status": "PASS" if metrics["signed"] else "INFO",
            "detail": "File carries an OpenPGP cleartext signature." if metrics["signed"] else "File is not OpenPGP-signed (optional but recommended for high-assurance sites).",
            "recommendation": "None." if metrics["signed"] else "Sign with gpg --clearsign security.txt for tamper evidence.",
        }
    )

    # Check 7 — unknown/typo'd fields
    unknown = sorted({name for name, _ in fields if name not in KNOWN_FIELDS})
    if unknown:
        findings.append(
            {
                "check": "7. Field Hygiene",
                "status": "WARN",
                "detail": f"Unrecognized field(s): {', '.join(unknown)} — possible typos.",
                "recommendation": f"Rename to RFC 9116 fields: {', '.join(sorted(KNOWN_FIELDS))}.",
            }
        )
    else:
        findings.append(
            {
                "check": "7. Field Hygiene",
                "status": "PASS" if fields else "WARN",
                "detail": "All fields recognized." if fields else "File parsed but contains no field lines.",
                "recommendation": "None." if fields else "Field: value lines required.",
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
        "module": "security.txt (RFC 9116)",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
