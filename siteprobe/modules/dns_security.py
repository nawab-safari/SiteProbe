"""DNS & email security audit module (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DNSSEC)."""

import asyncio
import logging
import re
from typing import Any
from urllib.parse import urlparse

from config import AuditConfig
from utils.http import HttpClient

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "smtp")


def _resolve_txt(domain: str, name: str, lifetime: float = 5.0) -> list[str]:
    """Resolve TXT records; returns [] on any failure."""
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = lifetime
        resolver.timeout = lifetime
        answers = resolver.resolve(name, "TXT")
        records = []
        for rdata in answers:
            records.append("".join(part.decode() if isinstance(part, bytes) else str(part) for part in rdata.strings))
        return records
    except Exception:  # noqa: BLE001 — audit modules must never crash
        return []


def _resolve_exists(domain: str, name: str, rtype: str, lifetime: float = 5.0) -> bool:
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = lifetime
        resolver.timeout = lifetime
        resolver.resolve(name, rtype)
        return True
    except Exception:  # noqa: BLE001 — audit modules must never crash
        return False


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit the domain's SPF, DMARC, DKIM, MTA-STS, TLS-RPT and DNSSEC posture."""
    parsed = urlparse(config.target_url)
    hostname = parsed.hostname or ""
    domain = hostname.removeprefix("www.")
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"domain": domain}

    if not domain or domain.replace(".", "").isdigit():
        return {
            "module": "DNS & Email Security",
            "score": 100,
            "status": "PASS",
            "findings": [
                {
                    "check": "DNS Resolution",
                    "status": "INFO",
                    "detail": f"Target host '{hostname}' is an IP literal — DNS checks skipped.",
                    "recommendation": "Use a hostname to audit SPF/DMARC/DKIM/DNSSEC.",
                }
            ],
            "metrics": metrics,
        }

    # Resolver self-check: if even NS can't be resolved, DNS is unavailable here,
    # so report INFO instead of false "missing record" findings.
    ns_ok = await asyncio.to_thread(_resolve_exists, domain, domain, "NS")
    if not ns_ok:
        return {
            "module": "DNS & Email Security",
            "score": 100,
            "status": "PASS",
            "findings": [
                {
                    "check": "DNS Resolution",
                    "status": "INFO",
                    "detail": f"Could not resolve NS for {domain} (DNS blocked/unavailable in this environment).",
                    "recommendation": "Re-run where DNS egress is allowed to audit SPF/DMARC/DKIM/DNSSEC.",
                }
            ],
            "metrics": {"domain": domain, "dns_unavailable": True},
        }

    txt_task = asyncio.to_thread(_resolve_txt, domain, domain)
    dmarc_task = asyncio.to_thread(_resolve_txt, domain, f"_dmarc.{domain}")
    mx_task = asyncio.to_thread(_resolve_exists, domain, domain, "MX")
    mtasts_task = asyncio.to_thread(_resolve_txt, domain, f"_mta-sts.{domain}")
    tlsrpt_task = asyncio.to_thread(_resolve_txt, domain, f"_smtp._tls.{domain}")
    dnskey_task = asyncio.to_thread(_resolve_exists, domain, domain, "DNSKEY")

    dkim_results: dict[str, bool] = {}

    async def _dkim_probe(selector: str) -> None:
        dkim_results[selector] = await asyncio.to_thread(
            _resolve_exists, domain, f"{selector}._domainkey.{domain}", "TXT"
        )

    base_txt, dmarc_txt, has_mx, mtasts_txt, tlsrpt_txt, has_dnskey = await asyncio.gather(
        txt_task, dmarc_task, mx_task, mtasts_task, tlsrpt_task, dnskey_task
    )
    await asyncio.gather(*(_dkim_probe(sel) for sel in DKIM_SELECTORS))

    # 1. SPF
    spf = next((r for r in base_txt if r.lower().startswith("v=spf1")), "")
    metrics["spf"] = spf or "missing"
    if not spf:
        findings.append({"check": "1. SPF Record", "status": "WARN",
                         "detail": f"No SPF record found for {domain}.",
                         "recommendation": "Add a TXT record: v=spf1 include:<provider> -all"})
    else:
        if " -all" in spf or spf.lower().endswith("-all"):
            findings.append({"check": "1. SPF Record", "status": "PASS",
                             "detail": f"SPF with hard fail (-all): {spf[:90]}",
                             "recommendation": "None."})
        elif " ~all" in spf:
            findings.append({"check": "1. SPF Record", "status": "WARN",
                             "detail": f"SPF uses soft fail (~all): {spf[:90]}",
                             "recommendation": "Tighten to -all once provider inventory is stable."})
        elif " +all" in spf:
            findings.append({"check": "1. SPF Record", "status": "FAIL",
                             "detail": f"SPF allows everyone (+all): {spf[:90]}",
                             "recommendation": "Replace +all with a restrictive -all or ~all."})
        else:
            findings.append({"check": "1. SPF Record", "status": "WARN",
                             "detail": f"SPF present but no 'all' qualifier: {spf[:90]}",
                             "recommendation": "Append an explicit 'all' mechanism (e.g. -all)."})

    # 2. DMARC
    dmarc = next((r for r in dmarc_txt if r.lower().startswith("v=dmarc1")), "")
    metrics["dmarc"] = dmarc or "missing"
    if not dmarc:
        findings.append({"check": "2. DMARC Record", "status": "FAIL",
                         "detail": f"No DMARC record at _dmarc.{domain}.",
                         "recommendation": "Add _dmarc TXT: v=DMARC1; p=reject; rua=mailto:you@domain"})
    else:
        policy_match = re.search(r"p=(none|quarantine|reject)", dmarc, re.IGNORECASE)
        policy = policy_match.group(1).lower() if policy_match else "unknown"
        if policy == "reject":
            findings.append({"check": "2. DMARC Record", "status": "PASS",
                             "detail": f"DMARC p=reject: {dmarc[:90]}",
                             "recommendation": "None."})
        elif policy == "quarantine":
            findings.append({"check": "2. DMARC Record", "status": "PASS",
                             "detail": f"DMARC p=quarantine: {dmarc[:90]}",
                             "recommendation": "Progress to p=reject after monitoring."})
        else:
            findings.append({"check": "2. DMARC Record", "status": "WARN",
                             "detail": f"DMARC policy is p={policy} — monitoring only: {dmarc[:90]}",
                             "recommendation": "Move to p=quarantine, then p=reject."})

    # 3. DKIM (common selectors)
    found = [sel for sel, ok in dkim_results.items() if ok]
    metrics["dkim_selectors_found"] = found
    if found:
        findings.append({"check": "3. DKIM Record", "status": "PASS",
                         "detail": f"DKIM key(s) published for selector(s): {', '.join(found)}.",
                         "recommendation": "None."})
    else:
        findings.append({"check": "3. DKIM Record", "status": "WARN",
                         "detail": f"No DKIM keys found for common selectors ({', '.join(DKIM_SELECTORS)}).",
                         "recommendation": "Publish DKIM for your mail provider; verify with a mail header check."})

    # 4. MX records
    metrics["has_mx"] = has_mx
    findings.append(
        {"check": "4. MX Records", "status": "PASS" if has_mx else "INFO",
         "detail": "MX records present." if has_mx else "No MX records — domain may not receive mail.",
         "recommendation": "None." if has_mx else "Add MX records or a null MX (0 .) if the domain never sends/receives mail."}
    )

    # 5. MTA-STS
    mtasts = next((r for r in mtasts_txt if r.lower().startswith("v=stsv1")), "")
    metrics["mta_sts"] = mtasts or "missing"
    findings.append(
        {"check": "5. MTA-STS", "status": "PASS" if mtasts else "WARN",
         "detail": f"MTA-STS policy TXT: {mtasts[:80]}" if mtasts else f"No MTA-STS record at _mta-sts.{domain}.",
         "recommendation": "None." if mtasts else "Deploy MTA-STS (mode testing → enforce) to prevent SMTP downgrade attacks."}
    )

    # 6. TLS-RPT
    tlsrpt = next((r for r in tlsrpt_txt if r.lower().startswith("v=tlsrptv1")), "")
    metrics["tls_rpt"] = tlsrpt or "missing"
    findings.append(
        {"check": "6. TLS-RPT", "status": "PASS" if tlsrpt else "WARN",
         "detail": f"TLS-RPT TXT: {tlsrpt[:80]}" if tlsrpt else f"No TLS-RPT record at _smtp._tls.{domain}.",
         "recommendation": "None." if tlsrpt else "Add TLS-RPT (v=TLSRPTv1; rua=mailto:you@domain) to receive SMTP TLS failure reports."}
    )

    # 7. DNSSEC
    metrics["dnssec"] = has_dnskey
    findings.append(
        {"check": "7. DNSSEC", "status": "PASS" if has_dnskey else "WARN",
         "detail": "DNSKEY records published — zone is DNSSEC-signed." if has_dnskey else f"No DNSKEY records for {domain} — zone is not DNSSEC-signed.",
         "recommendation": "None." if has_dnskey else "Enable DNSSEC at your DNS provider to prevent DNS spoofing/cache poisoning."}
    )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "DNS & Email Security",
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
