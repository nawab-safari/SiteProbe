"""Favicon & PWA readiness module — icons, manifest, theme-color, installability."""

import json
import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Check favicon, manifest, theme-color and iOS icon availability."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Favicon/PWA check failed for %s: %s", url, timed.error)
        return {
            "module": "Favicon & PWA Readiness",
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
            "metrics": {},
        }

    resp = timed.response
    parsed_url = urlparse(url)
    base = f"{parsed_url.scheme}://{parsed_url.netloc}"
    soup = BeautifulSoup(resp.text, "lxml")

    # 1. Favicon
    icon_rel_found: list[str] = []
    for link in soup.find_all("link"):
        rel = link.get("rel") or []
        rel_values = [r.lower() for r in (rel if isinstance(rel, list) else [rel])]
        href = link.get("href", "")
        for token in rel_values:
            if token in ("icon", "shortcut icon", "apple-touch-icon", "mask-icon", "manifest"):
                icon_rel_found.append(f"{token}: {href[:80]}")
    metrics["icons"] = icon_rel_found

    favicon_ok = any(item.startswith(("icon:", "shortcut icon:")) for item in icon_rel_found)
    # Fetch /favicon.ico as fallback evidence
    ico_timed = await http.get(urljoin(base + "/", "favicon.ico"))
    ico_ok = ico_timed.response is not None and ico_timed.response.status_code == 200
    metrics["favicon_ico"] = ico_ok
    if favicon_ok or ico_ok:
        detail = ("Declared in <link rel=icon>." if favicon_ok else "") + (" /favicon.ico → HTTP 200." if ico_ok else "")
        findings.append({"check": "1. Favicon", "status": "PASS",
                         "detail": detail.strip(), "recommendation": "None."})
    else:
        findings.append({"check": "1. Favicon", "status": "FAIL",
                         "detail": "No <link rel=\"icon\"> and /favicon.ico not found (HTTP 200).",
                         "recommendation": "Add a favicon.ico and <link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\">."})

    # 2. apple-touch-icon
    apple_touch = any(item.startswith("apple-touch-icon:") for item in icon_rel_found)
    metrics["apple_touch_icon"] = apple_touch
    findings.append(
        {"check": "2. Apple Touch Icon", "status": "PASS" if apple_touch else "WARN",
         "detail": "apple-touch-icon declared." if apple_touch else "No apple-touch-icon — blank icon on iOS home screens.",
         "recommendation": "None." if apple_touch else "Add <link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\"> (180×180)."}
    )

    # 3. Web app manifest
    manifest_href = None
    for link in soup.find_all("link"):
        rel = link.get("rel") or []
        rel_values = [r.lower() for r in (rel if isinstance(rel, list) else [rel])]
        if "manifest" in rel_values:
            manifest_href = link.get("href", "")
            break
    metrics["manifest_href"] = manifest_href
    manifest_json: dict[str, Any] | None = None
    if manifest_href:
        manifest_url = urljoin(url, manifest_href)
        m_timed = await http.get(manifest_url)
        if m_timed.response is not None and m_timed.response.status_code == 200:
            try:
                manifest_json = m_timed.response.json()
            except Exception:  # noqa: BLE001 — audit modules must never crash
                try:
                    manifest_json = json.loads(m_timed.response.text)
                except json.JSONDecodeError:
                    manifest_json = None
                    findings.append({"check": "3. Web Manifest", "status": "FAIL",
                                     "detail": f"Manifest at {manifest_url} is not valid JSON.",
                                     "recommendation": "Fix the manifest JSON syntax."})
        else:
            status = m_timed.response.status_code if m_timed.response is not None else "unreachable"
            findings.append({"check": "3. Web Manifest", "status": "FAIL",
                             "detail": f"Manifest link present but {manifest_url} returned HTTP {status}.",
                             "recommendation": "Serve the manifest at a reachable URL with Content-Type application/manifest+json."})
    else:
        findings.append({"check": "3. Web Manifest", "status": "WARN",
                         "detail": "No <link rel=\"manifest\"> — site is not installable as a PWA.",
                         "recommendation": "Add a web app manifest (name, icons, start_url, display, theme_color)."})

    metrics["manifest_valid"] = manifest_json is not None
    if manifest_json is not None:
        missing_keys = [k for k in ("name", "short_name", "start_url", "display", "icons") if k not in manifest_json]
        icons = manifest_json.get("icons") or []
        has_512 = any("512x512" in str(icon.get("sizes", "")) for icon in icons if isinstance(icon, dict))
        metrics["manifest_icons"] = len(icons) if isinstance(icons, list) else 0
        if missing_keys:
            findings.append({"check": "3. Web Manifest", "status": "WARN",
                             "detail": f"Manifest missing key(s): {', '.join(missing_keys)}.",
                             "recommendation": "Complete name, short_name, start_url, display, and icons (192 + 512)."})
        elif not has_512:
            findings.append({"check": "3. Web Manifest", "status": "WARN",
                             "detail": "Manifest has no 512×512 icon — required for installability.",
                             "recommendation": "Add a 512×512 PNG icon."})
        else:
            findings.append({"check": "3. Web Manifest", "status": "PASS",
                             "detail": f"Manifest valid ({len(icons)} icon(s), keys complete).",
                             "recommendation": "None."})

    # 4. theme-color
    theme_color = None
    for meta in soup.find_all("meta"):
        if (meta.get("name") or "").lower() == "theme-color":
            theme_color = meta.get("content", "")
            break
    metrics["theme_color"] = theme_color
    findings.append(
        {"check": "4. theme-color", "status": "PASS" if theme_color else "WARN",
         "detail": f"theme-color = {theme_color}." if theme_color else "No <meta name=\"theme-color\"> — browser UI will use default.",
         "recommendation": "None." if theme_color else "Add <meta name=\"theme-color\" content=\"#RRGGBB\">."}
    )

    # 5. manifest + HTTPS start_url reachability (only if manifest parsed)
    if manifest_json is not None:
        display = str(manifest_json.get("display", "")).lower()
        icons = manifest_json.get("icons") or []
        has_192 = any("192x192" in str(icon.get("sizes", "")) for icon in icons if isinstance(icon, dict))
        installable = bool(manifest_json.get("name") or manifest_json.get("short_name")) and has_192 and display in ("standalone", "fullscreen", "minimal-ui")
        metrics["installable"] = installable
        findings.append(
            {"check": "5. Installability", "status": "PASS" if installable else "WARN",
             "detail": "Meets baseline installability (name + 192 icon + standalone display)." if installable else "Missing name, 192×192 icon, or standalone display — not installable.",
             "recommendation": "None." if installable else "Set display=standalone and provide a 192×192 icon plus name."}
        )
    else:
        metrics["installable"] = False

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Favicon & PWA Readiness",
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
