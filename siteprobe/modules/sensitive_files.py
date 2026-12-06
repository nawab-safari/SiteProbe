"""Sensitive file exposure module — probes well-known sensitive paths.

This is the ONLY SiteProbe module that sends requests beyond the target page.
It performs plain, read-only GET requests against well-known paths (no payloads,
no methods other than GET/HEAD). Because it actively probes the target, it only
runs with --active, exactly like the XSS injection tests.
"""

import logging
from typing import Any
from urllib.parse import urlparse

from config import AuditConfig
from utils.http import HttpClient

# path -> (label, severity, verification substring or None)
# None means "any 2xx/3xx with a body is suspicious enough to report".
PROBES: list[tuple[str, str, str]] = [
    ("/.env", "Environment secrets file", "sev=Critical"),
    ("/.env.bak", "Environment secrets backup", "sev=Critical"),
    ("/.env.production", "Production environment file", "sev=Critical"),
    ("/.git/HEAD", "Git repository metadata", "sev=Critical"),
    ("/.git/config", "Git repository config", "sev=Critical"),
    ("/.gitignore", "Git ignore file", "sev=Low"),
    ("/.svn/entries", "SVN metadata", "sev=High"),
    ("/.DS_Store", "macOS folder metadata", "sev=Medium"),
    ("/.htaccess", "Apache access config", "sev=High"),
    ("/web.config", "IIS configuration file", "sev=High"),
    ("/wp-config.php.bak", "WordPress config backup", "sev=Critical"),
    ("/wp-config.php~", "WordPress config backup", "sev=Critical"),
    ("/config.php.bak", "PHP config backup", "sev=Critical"),
    ("/backup.zip", "Backup archive", "sev=High"),
    ("/backup.tar.gz", "Backup archive", "sev=High"),
    ("/db.sql", "Database dump", "sev=Critical"),
    ("/dump.sql", "Database dump", "sev=Critical"),
    ("/.well-known/security.txt", "security.txt disclosure policy (expected to exist)", "sev=Info"),
    ("/composer.lock", "Composer lock file", "sev=Low"),
    ("/package-lock.json", "npm lock file", "sev=Low"),
    ("/.aws/credentials", "AWS credentials file", "sev=Critical"),
    ("/server-status", "Apache server-status page", "sev=High"),
    ("/server-info", "Apache server-info page", "sev=High"),
    ("/actuator/env", "Spring Actuator env (secrets)", "sev=Critical"),
    ("/actuator/health", "Spring Actuator health", "sev=Medium"),
    ("/actuator/beans", "Spring Actuator beans", "sev=High"),
    ("/phpinfo.php", "phpinfo() disclosure page", "sev=High"),
    ("/info.php", "phpinfo() disclosure page", "sev=High"),
    ("/.well-known/openid-configuration", "OpenID discovery metadata (usually public)", "sev=Info"),
]

# Body fingerprints that confirm the file is real (not a custom 404 page).
CONTENT_SIGNATURES: dict[str, tuple[str, ...]] = {
    "/.env": ("DB_PASSWORD", "APP_KEY", "AWS_SECRET", "SECRET", "PASSWORD", "DATABASE_URL", "API_KEY"),
    "/.env.bak": ("DB_PASSWORD", "APP_KEY", "SECRET", "PASSWORD", "DATABASE_URL"),
    "/.env.production": ("DB_PASSWORD", "APP_KEY", "SECRET", "PASSWORD", "DATABASE_URL"),
    "/.git/HEAD": ("ref: refs/heads/",),
    "/.git/config": ("[core]", "[remote "),
    "/.gitignore": ("node_modules", "__pycache__", ".env", "dist/", "*.log"),
    "/.htaccess": ("RewriteEngine", "AuthType", "Options ", "Header "),
    "/web.config": ("<configuration>", "<system.webServer>"),
    "/config.php.bak": ("<?php", "DB_PASSWORD", "define(", "mysql_connect"),
    "/db.sql": ("CREATE TABLE", "INSERT INTO", "DROP TABLE", "-- ", "SET NAMES"),
    "/dump.sql": ("CREATE TABLE", "INSERT INTO", "DROP TABLE", "-- ", "SET NAMES"),
    "/actuator/health": ('"status"',),
    "/actuator/beans": ('"beans"', '"contextId"'),
    "/.svn/entries": ("dir", "svn:"),
    "/wp-config.php.bak": ("DB_PASSWORD", "DB_NAME", "DB_USER", "table_prefix"),
    "/wp-config.php~": ("DB_PASSWORD", "DB_NAME", "DB_USER", "table_prefix"),
    "/composer.lock": ('"packages"', '"content-hash"'),
    "/package-lock.json": ('"lockfileVersion"', '"node_modules/'),
    "/.aws/credentials": ("aws_access_key_id", "aws_secret_access_key"),
    "/phpinfo.php": ("phpinfo()", "PHP Version", "Configuration File"),
    "/info.php": ("phpinfo()", "PHP Version", "Configuration File"),
    "/actuator/env": ('"propertySources"', '"activeProfiles"'),
}


def _looks_like_html_document(body: str) -> bool:
    """True for HTML pages (SPA/catch-all 200s) — never the content of a sensitive file."""
    head = body.strip().lower()[:512]
    return (
        head.startswith(("<!doctype html", "<html", "<head", "<?xml"))
        or ("<html" in head and "</html>" not in head and "<body" in head)
        or ("<body" in head and ("<head" in head or "<title" in head))
    )


def _looks_real(path: str, body: str, content_type: str) -> bool:
    if _looks_like_html_document(body):
        return False
    sigs = CONTENT_SIGNATURES.get(path)
    if sigs:
        return any(sig.lower() in body.lower() for sig in sigs)
    # Generic fallback: substantial non-HTML body that is not an error page.
    stripped = body.strip().lower()
    if not stripped:
        return False
    error_markers = ("<title>404", "page not found", "not found</title>", "error 404", "404 not found")
    if any(marker in stripped for marker in error_markers):
        return False
    return len(body) > 16


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Probe well-known sensitive paths (only with --active)."""
    url = config.target_url
    base = url.rstrip("/")
    parsed = urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"probes_sent": 0}

    if not getattr(config, "active", False):
        return {
            "module": "Sensitive File Exposure",
            "score": 100,
            "status": "PASS",
            "findings": [
                {
                    "check": "Sensitive Path Probes",
                    "status": "INFO",
                    "detail": "Skipped — probes well-known paths on the target; re-run with --active.",
                    "recommendation": "Pass --active only against targets you are authorized to test.",
                }
            ],
            "metrics": metrics,
        }

    exposed: list[tuple[str, str, str]] = []
    pass_notes: list[dict[str, str]] = []
    for path, label, _sev in PROBES:
        metrics["probes_sent"] += 1
        probe_url = origin + path
        timed = await http.get(probe_url)
        resp = timed.response
        if resp is None:
            logger.debug("Sensitive-path probe failed for %s: %s", probe_url, timed.error)
            continue
        if resp.status_code in (200, 206):
            body = resp.text[:8192]
            if path in ("/.well-known/security.txt", "/.well-known/openid-configuration"):
                pass_notes.append(
                    {
                        "check": f"{path}",
                        "status": "PASS",
                        "detail": (
                            "security.txt is published (RFC 9116) — encouraged."
                            if path.endswith("security.txt")
                            else "OpenID configuration is public by design — not a leak."
                        ),
                        "recommendation": "None.",
                    }
                )
                continue
            if _looks_real(path, body, resp.headers.get("Content-Type", "")):
                exposed.append((path, label, _sev.replace("sev=", "")))
        elif resp.status_code in (401, 403):
            logger.debug("Sensitive path %s exists but is access-controlled (%s)", path, resp.status_code)

    if exposed:
        severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        worst = min((sev for _p, _l, sev in exposed), key=lambda s: severity_rank.get(s, 4))
        for path, label, sev in exposed:
            findings.append(
                {
                    "check": f"Exposed: {path}",
                    "status": "FAIL" if sev in ("Critical", "High") else "WARN",
                    "severity": sev,
                    "url": origin + path,
                    "parameter": "n/a",
                    "type": "Sensitive file exposure",
                    "fix": f"Remove or block public access to {path} at the edge/web server; rotate any leaked secrets.",
                    "detail": f"{label} is publicly accessible at {origin + path}.",
                    "recommendation": f"Remove {path} from the web root and block it in server config; rotate exposed secrets.",
                }
            )
        metrics["exposed"] = [p for p, _l, _s in exposed]
        score_penalty = min(100, sum({"Critical": 60, "High": 35, "Medium": 15, "Low": 5}.get(sev, 0) for _p, _l, sev in exposed))
        score = max(0, 100 - score_penalty)
        status = "FAIL" if worst in ("Critical", "High") else "WARN"
        findings.extend(pass_notes)
    else:
        findings.append(
            {
                "check": "Sensitive Path Probes",
                "status": "PASS",
                "detail": f"No sensitive files exposed across {metrics['probes_sent']} probed paths.",
                "recommendation": "None.",
            }
        )
        findings.extend(pass_notes)
        metrics["exposed"] = []
        score, status = 100, "PASS"

    return {
        "module": "Sensitive File Exposure",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
