"""RDAP domain-registration intelligence (registrar, age, expiry, DNSSEC)."""

import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote_plus, urlparse

from config import AuditConfig
from utils.http import HttpClient

RDAP_BASE = "https://rdap.org/domain/"


def _parse_rdap(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract the registration facts we care about; tolerate schema variance."""
    facts: dict[str, Any] = {}

    registrar = ""
    for entity in payload.get("entities", []):
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles", [])
        if isinstance(roles, list) and any(str(role).lower() == "registrar" for role in roles):
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
            break
    facts["registrar"] = registrar or "unknown"

    events = payload.get("events", [])
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        date = event.get("eventDate", "")
        if action in ("registration", "expiration") and date:
            try:
                parsed = datetime.fromisoformat(str(date))  # 3.11+ parses Z and offsets
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                facts[f"{action}_date"] = parsed
            except ValueError:
                facts[f"{action}_date"] = str(date)

    facts["status"] = [str(s) for s in payload.get("status", []) if s]
    facts["nameservers"] = len(payload.get("nameservers", [])) if isinstance(payload.get("nameservers"), list) else 0
    facts["dnssec"] = bool(payload.get("secureDNS", {}).get("delegationSigned")) if isinstance(payload.get("secureDNS"), dict) else False
    return facts


def _days_until(target: datetime | str, now: datetime) -> int | None:
    if isinstance(target, str):
        return None
    if target.tzinfo is None:
        target = target.replace(tzinfo=UTC)
    return (target - now).days


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Fetch RDAP registration data for the target domain."""
    url = config.target_url
    hostname = (urlparse(url).hostname or "").lower()
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    if not hostname or hostname.replace(".", "").isdigit():
        findings.append(
            {
                "check": "RDAP Lookup",
                "status": "INFO",
                "detail": f"Host '{hostname or '(empty)'}' is an IP literal — RDAP requires a domain name.",
                "recommendation": "Use a hostname to audit registration intelligence.",
            }
        )
        return _finish(findings, metrics, module="RDAP Domain Intelligence", force_status="INFO")

    if getattr(config, "skip_external", False):
        findings.append(
            {
                "check": "RDAP Lookup",
                "status": "INFO",
                "detail": "Skipped external rdap.org query (--skip-external).",
                "recommendation": "Query https://lookup.icann.org/ or your registrar for WHOIS/RDAP data.",
            }
        )
        return _finish(findings, metrics, module="RDAP Domain Intelligence", force_status="INFO")

    try:
        rdap_resp = await http.get(RDAP_BASE + quote_plus(hostname))
    except Exception as exc:  # defensive: http client already swallows; belt and braces  # noqa: BLE001 — audit modules must never crash
        logger.debug("RDAP request failed for %s: %s", hostname, exc)
        rdap_resp = None

    if rdap_resp is None or rdap_resp.response is None:
        logger.debug("RDAP unreachable for %s: %s", hostname, getattr(rdap_resp, "error", "unknown"))
        findings.append(
            {
                "check": "RDAP Lookup",
                "status": "WARN",
                "detail": "rdap.org unreachable or rate-limited in this environment.",
                "recommendation": "Check RDAP manually at https://lookup.icann.org/.",
            }
        )
        return _finish(findings, metrics, module="RDAP Domain Intelligence")

    if rdap_resp.response.status_code != 200:
        findings.append(
            {
                "check": "RDAP Lookup",
                "status": "INFO",
                "detail": f"RDAP returned HTTP {rdap_resp.response.status_code} for '{hostname}' (unregistered or registry without RDAP).",
                "recommendation": "Verify registration status with your registrar.",
            }
        )
        return _finish(findings, metrics, module="RDAP Domain Intelligence", force_status="INFO")

    try:
        payload = rdap_resp.response.json()
        if not isinstance(payload, dict):
            raise TypeError("RDAP payload is not a JSON object")
        facts = _parse_rdap(payload)
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.debug("RDAP parse failed for %s: %s", hostname, exc)
        findings.append(
            {
                "check": "RDAP Lookup",
                "status": "WARN",
                "detail": f"Could not parse RDAP response: {exc}",
                "recommendation": "Check RDAP manually at https://lookup.icann.org/.",
            }
        )
        return _finish(findings, metrics, module="RDAP Domain Intelligence")

    metrics.update(
        {
            "registrar": facts["registrar"],
            "registration_date": facts["registration_date"].isoformat() if isinstance(facts.get("registration_date"), datetime) else facts.get("registration_date"),
            "expiration_date": facts["expiration_date"].isoformat() if isinstance(facts.get("expiration_date"), datetime) else facts.get("expiration_date"),
            "status": facts["status"],
            "nameserver_count": facts["nameservers"],
            "dnssec": facts["dnssec"],
        }
    )

    now = datetime.now(UTC)
    reg_date = facts.get("registration_date")
    if isinstance(reg_date, datetime):
        age_days = max(0, (now - reg_date).days)
        if age_days < 90:
            findings.append(
                {
                    "check": "1. Domain Age",
                    "status": "WARN",
                    "detail": f"Domain is only {age_days} day(s) old — elevated fraud/impersonation risk.",
                    "recommendation": "Expect scrutiny; aged domains are trusted more by users and filters.",
                }
            )
        else:
            findings.append(
                {
                    "check": "1. Domain Age",
                    "status": "PASS",
                    "detail": f"Registered {reg_date.date().isoformat()} ({age_days} days ago).",
                    "recommendation": "None.",
                }
            )
        metrics["age_days"] = age_days

    exp_date = facts.get("expiration_date")
    exp_days = _days_until(exp_date, now) if exp_date else None
    if exp_days is not None:
        if exp_days < 0:
            findings.append(
                {
                    "check": "2. Expiration",
                    "status": "FAIL",
                    "detail": f"Domain expired {abs(exp_days)} day(s) ago — it may lapse at any time.",
                    "recommendation": "Renew immediately and enable auto-renew.",
                }
            )
        elif exp_days < 30:
            findings.append(
                {
                    "check": "2. Expiration",
                    "status": "FAIL",
                    "detail": f"Domain expires in {exp_days} day(s) — lapse risk.",
                    "recommendation": "Renew now and enable auto-renew.",
                }
            )
        elif exp_days < 90:
            findings.append(
                {
                    "check": "2. Expiration",
                    "status": "WARN",
                    "detail": f"Domain expires in {exp_days} day(s).",
                    "recommendation": "Renew soon; consider multi-year registration.",
                }
            )
        else:
            findings.append(
                {
                    "check": "2. Expiration",
                    "status": "PASS",
                    "detail": f"Domain valid for {exp_days} more day(s) (expires {exp_date.date().isoformat() if isinstance(exp_date, datetime) else exp_date}).",
                    "recommendation": "None.",
                }
            )
        metrics["expires_in_days"] = exp_days

    findings.append(
        {
            "check": "3. Registrar & Status",
            "status": "INFO",
            "detail": f"Registrar: {facts['registrar']} | nameservers: {facts['nameservers']} | status: {', '.join(facts['status']) or 'n/a'}",
            "recommendation": "None.",
        }
    )
    findings.append(
        {
            "check": "4. DNSSEC at Registry",
            "status": "PASS" if facts["dnssec"] else "WARN",
            "detail": "Registry reports the zone is DNSSEC-signed." if facts["dnssec"] else "Registry does not report DNSSEC delegation signing.",
            "recommendation": "None." if facts["dnssec"] else "Enable DNSSEC at your registrar/DNS provider.",
        }
    )

    return _finish(findings, metrics, module="RDAP Domain Intelligence")


def _finish(
    findings: list[dict[str, str]],
    metrics: dict[str, Any],
    *,
    module: str,
    force_status: str | None = None,
) -> dict[str, Any]:
    if force_status:
        score = 0 if force_status == "FAIL" else 100
        return {
            "module": module,
            "score": score,
            "status": force_status,
            "findings": findings,
            "metrics": metrics,
        }
    scored = [f for f in findings if f["status"] != "INFO"]
    if not scored:
        score = 100
        status = "PASS"
    else:
        points = sum(1.0 if f["status"] == "PASS" else 0.5 for f in scored if f["status"] != "FAIL")
        score = round((points / len(scored)) * 100)
        status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": module,
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
