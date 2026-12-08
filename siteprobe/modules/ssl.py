"""SSL/TLS security audit module using Python's ssl and cryptography libraries."""

import asyncio
import datetime
import logging
import re
import shutil
import socket
import ssl
import subprocess
from typing import Any
from urllib.parse import quote_plus, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID
from utils.http import HttpClient

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON")


def _inspect_tls_with_cryptography(
    hostname: str, port: int = 443, timeout: float = 10.0, verify: bool = True
) -> dict[str, Any]:
    """Perform TLS handshake and parse X.509 certificate with cryptography.

    With verify=False the handshake is made WITHOUT chain/hostname verification
    so certificate details (expiry, issuer, SANs) can be reported even for
    broken/self-signed certs; callers must record that trust failed separately.
    """
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((hostname, port), timeout=timeout) as sock,
        ctx.wrap_socket(sock, server_hostname=hostname) as ssock,
    ):
            der_cert = ssock.getpeercert(binary_form=True)
            protocol = ssock.version() or "Unknown"
            cipher = ssock.cipher()

    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    now = datetime.datetime.now(datetime.UTC)
    not_after = cert.not_valid_after_utc
    days_remaining = (not_after - now).days

    issuer_cn = _extract_name_attr(cert.issuer, x509.NameOID.ORGANIZATION_NAME) or _extract_name_attr(
        cert.issuer, x509.NameOID.COMMON_NAME
    )
    subject_cn = _extract_name_attr(cert.subject, x509.NameOID.COMMON_NAME) or hostname

    san_domains: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_domains = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san_domains = [subject_cn]

    is_wildcard = any(d.startswith("*.") for d in san_domains) or subject_cn.startswith("*.")

    return {
        "protocol": protocol,
        "cipher": cipher[0] if cipher else "Unknown",
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "issuer": issuer_cn or "Unknown",
        "subject": subject_cn,
        "expires": not_after.strftime("%Y-%m-%d"),
        "days_remaining": days_remaining,
        "san_domains": san_domains,
        "is_wildcard": is_wildcard,
        "chain_trusted": verify,
    }


def _extract_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else ""


def _check_ocsp_stapling(hostname: str, port: int = 443) -> bool | None:
    """Use openssl s_client -status to check if OCSP stapling is enabled."""
    if not shutil.which("openssl"):
        return None
    try:
        proc = subprocess.run(
            ["openssl", "s_client", "-connect", f"{hostname}:{port}", "-status", "-servername", hostname],
            check=False,
            input=b"",
            capture_output=True,
            timeout=8,
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None
    out = proc.stdout.decode("utf-8", errors="ignore")
    if "OCSP Response Status: successful" in out:
        return True
    if "OCSP response: no response sent" in out:
        return False
    return False


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Run all 10 SSL/TLS security checks against the target URL."""
    parsed = urlparse(config.target_url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"scheme": parsed.scheme, "hostname": hostname}

    if parsed.scheme != "https":
        findings.append(
            {
                "check": "1. SSL Certificate Validity",
                "status": "FAIL",
                "detail": "Target URL does not use HTTPS.",
                "recommendation": "Enable HTTPS with a valid TLS certificate.",
            }
        )
        return {
            "module": "SSL / TLS Security",
            "score": 0,
            "status": "FAIL",
            "findings": findings,
            "metrics": metrics,
        }

    # 1-4 & 10. Certificate validity, chain, TLS version, cipher suites, Wildcard/SAN
    tls_info: dict[str, Any] | None = None
    trust_error: Exception | None = None
    try:
        tls_info = await asyncio.to_thread(
            _inspect_tls_with_cryptography, hostname, port, config.timeout, verify=True
        )
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        trust_error = exc
        logger.error("TLS verification failed for %s: %s", hostname, exc)
        try:
            tls_info = await asyncio.to_thread(
                _inspect_tls_with_cryptography, hostname, port, config.timeout, verify=False
            )
            logger.info("Unverified TLS probe succeeded for %s (cert details available)", hostname)
        except Exception as exc2:  # noqa: BLE001 — audit modules must never crash
            logger.error("TLS handshake failed entirely for %s: %s", hostname, exc2)
            tls_info = None

    if tls_info is not None:
        metrics.update(tls_info)
        cert_validity_check: dict[str, str] | None = None
        if trust_error is not None:
            cert_validity_check = {
                "check": "1. SSL Certificate Validity",
                "status": "FAIL",
                "detail": (
                    f"Certificate NOT trusted: {trust_error}. "
                    f"(Unverified: expires {tls_info['expires']} "
                    f"({tls_info['days_remaining']} days), issuer {tls_info['issuer']}.)"
                ),
                "recommendation": "Fix the certificate chain: valid CA-issued cert matching the hostname, unexpired.",
            }

        # 1. Certificate validity
        days = tls_info["days_remaining"]
        if cert_validity_check is not None:
            findings.append(cert_validity_check)
        elif days < 0:
            findings.append(
                {
                    "check": "1. SSL Certificate Validity",
                    "status": "FAIL",
                    "detail": f"Certificate expired {abs(days)} days ago ({tls_info['expires']}).",
                    "recommendation": "Renew SSL/TLS certificate immediately.",
                }
            )
        elif days <= 0:
            findings.append(
                {
                    "check": "1. SSL Certificate Validity",
                    "status": "FAIL",
                    "detail": f"Certificate expires TODAY ({tls_info['expires']}).",
                    "recommendation": "Renew SSL/TLS certificate immediately.",
                }
            )
        elif days < 30:
            findings.append(
                {
                    "check": "1. SSL Certificate Validity",
                    "status": "WARN",
                    "detail": f"Expires in {days} days ({tls_info['expires']}).",
                    "recommendation": "Renew SSL/TLS certificate soon (< 30 days remaining).",
                }
            )
        else:
            findings.append(
                {
                    "check": "1. SSL Certificate Validity",
                    "status": "PASS",
                    "detail": f"Valid for {days} days (expires {tls_info['expires']}).",
                    "recommendation": "None.",
                }
            )

        # 2. Certificate chain
        if trust_error is None:
            findings.append(
                {
                    "check": "2. Certificate Chain",
                    "status": "PASS",
                    "detail": f"Trusted CA chain verified (Issuer: {tls_info['issuer']}).",
                    "recommendation": "None.",
                }
            )
        else:
            findings.append(
                {
                    "check": "2. Certificate Chain",
                    "status": "FAIL",
                    "detail": f"Chain not trusted: {trust_error}",
                    "recommendation": "Install the full intermediate chain from your CA and ensure the hostname matches the certificate.",
                }
            )

        # 3. TLS version
        proto = tls_info["protocol"]
        if proto == "TLSv1.3":
            findings.append(
                {
                    "check": "3. TLS Version",
                    "status": "PASS",
                    "detail": "Negotiated TLSv1.3 (preferred).",
                    "recommendation": "None.",
                }
            )
        elif proto == "TLSv1.2":
            findings.append(
                {
                    "check": "3. TLS Version",
                    "status": "PASS",
                    "detail": "Negotiated TLSv1.2 (acceptable; consider enabling TLSv1.3).",
                    "recommendation": "Enable TLSv1.3 for optimal performance and security.",
                }
            )
        else:
            findings.append(
                {
                    "check": "3. TLS Version",
                    "status": "FAIL",
                    "detail": f"Deprecated TLS version negotiated: {proto}.",
                    "recommendation": "Disable TLS 1.0/1.1 and require TLS 1.2+.",
                }
            )

        # 4. Cipher suites
        cipher_name = tls_info["cipher"].upper()
        is_weak = any(tok in cipher_name for tok in WEAK_CIPHER_TOKENS)
        if is_weak:
            findings.append(
                {
                    "check": "4. Cipher Suites",
                    "status": "FAIL",
                    "detail": f"Weak cipher negotiated: {tls_info['cipher']}.",
                    "recommendation": "Disable RC4, DES, 3DES, NULL, and EXPORT ciphers.",
                }
            )
        else:
            findings.append(
                {
                    "check": "4. Cipher Suites",
                    "status": "PASS",
                    "detail": f"Strong cipher negotiated: {tls_info['cipher']}.",
                    "recommendation": "None.",
                }
            )

        # 10. Wildcard vs SAN certificate
        cert_type = "Wildcard" if tls_info["is_wildcard"] else "Standard/SAN"
        san_preview = ", ".join(tls_info["san_domains"][:4])
        findings.append(
            {
                "check": "10. Wildcard vs SAN Cert",
                "status": "INFO",
                "detail": f"{cert_type} cert covering {len(tls_info['san_domains'])} domain(s): {san_preview}",
                "recommendation": "None.",
            }
        )

    else:
        findings.append(
            {
                "check": "1. SSL Certificate & Chain",
                "status": "FAIL",
                "detail": f"TLS handshake failed: {trust_error}",
                "recommendation": "Verify TLS configuration: reachable on 443, cert installed, TLS 1.2+ enabled.",
            }
        )

    # 5. HSTS header & 7. Mixed content
    https_resp = await http.get(config.target_url)
    if https_resp.response is None:
        metrics["https_fetch_error"] = https_resp.error
        findings.append(
            {
                "check": "5. HSTS Header",
                "status": "INFO",
                "detail": f"HTTPS page fetch failed ({https_resp.error}); HSTS and mixed-content checks skipped.",
                "recommendation": "Fix TLS trust so security headers can be evaluated (or audit from a browser behind the cert).",
            }
        )
    if https_resp.response is not None:
        hsts = https_resp.response.headers.get("Strict-Transport-Security", "")
        max_age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        max_age = int(max_age_match.group(1)) if max_age_match else 0
        metrics["hsts_max_age"] = max_age
        if hsts and max_age >= 31536000:
            findings.append(
                {
                    "check": "5. HSTS Header",
                    "status": "PASS",
                    "detail": f"Strict-Transport-Security present (max-age={max_age}).",
                    "recommendation": "None.",
                }
            )
        elif hsts:
            findings.append(
                {
                    "check": "5. HSTS Header",
                    "status": "WARN",
                    "detail": f"HSTS present but max-age={max_age} (< 31536000).",
                    "recommendation": "Set max-age >= 31536000 (1 year).",
                }
            )
        else:
            findings.append(
                {
                    "check": "5. HSTS Header",
                    "status": "FAIL",
                    "detail": "Missing Strict-Transport-Security header.",
                    "recommendation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                }
            )

        # 7. Mixed content
        soup = BeautifulSoup(https_resp.response.text, "lxml")
        mixed_urls: list[str] = []
        for tag, attr in [("script", "src"), ("img", "src"), ("link", "href"), ("iframe", "src")]:
            for el in soup.find_all(tag):
                val = (el.get(attr) or "").strip()
                if val.lower().startswith("http://"):
                    mixed_urls.append(val)
        metrics["mixed_content_count"] = len(mixed_urls)
        if mixed_urls:
            findings.append(
                {
                    "check": "7. Mixed Content",
                    "status": "FAIL",
                    "detail": f"Found {len(mixed_urls)} http:// asset(s) on HTTPS page.",
                    "recommendation": "Update all asset URLs to https:// or protocol-relative.",
                }
            )
        else:
            findings.append(
                {
                    "check": "7. Mixed Content",
                    "status": "PASS",
                    "detail": "No mixed http:// assets detected.",
                    "recommendation": "None.",
                }
            )

    # 6. HTTP -> HTTPS redirect
    http_resp = await http.get(f"http://{hostname}")
    if http_resp.response is not None and str(http_resp.response.url).startswith("https://"):
        findings.append(
            {
                "check": "6. HTTP -> HTTPS Redirect",
                "status": "PASS",
                "detail": "Port 80 HTTP redirects to HTTPS.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "6. HTTP -> HTTPS Redirect",
                "status": "WARN",
                "detail": "HTTP did not redirect to HTTPS (or port 80 unreachable).",
                "recommendation": "Configure 301 redirect from HTTP (80) to HTTPS (443).",
            }
        )

    # 8. Certificate Transparency logs (crt.sh)
    if getattr(config, "skip_external", False):
        findings.append(
            {
                "check": "8. Certificate Transparency",
                "status": "INFO",
                "detail": "Skipped external crt.sh query (--skip-external).",
                "recommendation": "Query https://crt.sh manually if CT visibility is required.",
            }
        )
        crt_resp = None
    else:
        crt_resp = await http.get(f"https://crt.sh/?q={quote_plus(hostname)}&output=json")
    if crt_resp is not None and crt_resp.response is not None and crt_resp.response.status_code == 200:
        try:
            entries = crt_resp.response.json()
            metrics["ct_log_entries"] = len(entries)
            findings.append(
                {
                    "check": "8. Certificate Transparency",
                    "status": "PASS",
                    "detail": f"Found {len(entries)} CT log entry/entries on crt.sh.",
                    "recommendation": "Review CT logs periodically for unexpected certificates.",
                }
            )
        except Exception:  # noqa: BLE001 — audit modules must never crash
            findings.append(
                {
                    "check": "8. Certificate Transparency",
                    "status": "WARN",
                    "detail": "Could not parse crt.sh CT log response.",
                    "recommendation": "Verify CT logs manually at https://crt.sh.",
                }
            )
    elif not getattr(config, "skip_external", False):
        findings.append(
            {
                "check": "8. Certificate Transparency",
                "status": "WARN",
                "detail": "crt.sh API unreachable in current environment.",
                "recommendation": "Check CT logs at https://crt.sh.",
            }
        )

    # 9. OCSP stapling
    ocsp_enabled = await asyncio.to_thread(_check_ocsp_stapling, hostname, port)
    metrics["ocsp_stapling"] = ocsp_enabled
    if ocsp_enabled is True:
        findings.append(
            {
                "check": "9. OCSP Stapling",
                "status": "PASS",
                "detail": "OCSP stapling is enabled.",
                "recommendation": "None.",
            }
        )
    elif ocsp_enabled is False:
        findings.append(
            {
                "check": "9. OCSP Stapling",
                "status": "WARN",
                "detail": "OCSP stapling not detected.",
                "recommendation": "Enable OCSP stapling on your web server/TLS terminator.",
            }
        )
    else:
        findings.append(
            {
                "check": "9. OCSP Stapling",
                "status": "INFO",
                "detail": "OpenSSL not available or handshake timed out for OCSP check.",
                "recommendation": "Verify OCSP stapling with openssl s_client -status.",
            }
        )

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "SSL / TLS Security",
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
