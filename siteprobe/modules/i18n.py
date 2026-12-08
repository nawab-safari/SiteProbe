"""Internationalization audit — html lang, hreflang reciprocity, dir attribute."""

import logging
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

LANG_TAG_RE = re.compile(r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$")
MAX_ALTERNATES = 12


def _normalize_url(u: str) -> str:
    parsed = urlparse(u)
    path = parsed.path or "/"
    return f"{parsed.scheme}://{parsed.netloc}{path}".rstrip("/")


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit i18n signals in markup; optionally verify hreflang return links."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"hreflang_count": 0, "alternates_checked": 0}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("i18n check failed for %s: %s", url, timed.error)
        return {
            "module": "Internationalization (i18n)",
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
        soup = BeautifulSoup(resp.content, "lxml")
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.error("i18n parse failed for %s: %s", url, exc)
        return {
            "module": "Internationalization (i18n)",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "HTML Parse",
                    "status": "FAIL",
                    "detail": f"Could not parse page HTML: {exc}",
                    "recommendation": "Ensure the page returns valid HTML.",
                }
            ],
            "metrics": metrics,
        }

    html_tag = soup.find("html")
    html_lang = (html_tag.get("lang") if html_tag else None) or ""
    html_lang = str(html_lang).strip()
    html_dir = (str(html_tag.get("dir") or "").strip().lower() if html_tag else "") or "ltr"

    # Check 1 — <html lang> present and well-formed
    if not html_lang:
        findings.append(
            {
                "check": "1. HTML lang Attribute",
                "status": "FAIL",
                "detail": "<html> has no lang attribute — screen readers and SEO can't detect language.",
                "recommendation": "Add <html lang=\"en\"> (or the page's actual language).",
            }
        )
    elif not LANG_TAG_RE.match(html_lang):
        findings.append(
            {
                "check": "1. HTML lang Attribute",
                "status": "WARN",
                "detail": f"lang='{html_lang}' is not a well-formed BCP-47-ish tag.",
                "recommendation": "Use primary subtag + region, e.g. en, pt-BR, zh-Hant-TW.",
            }
        )
    else:
        findings.append(
            {
                "check": "1. HTML lang Attribute",
                "status": "PASS",
                "detail": f"lang='{html_lang}' declared.",
                "recommendation": "None.",
            }
        )
    metrics["html_lang"] = html_lang or None
    metrics["html_dir"] = html_dir

    # Check 2 — Content-Language header vs html lang
    content_language = (resp.headers.get("content-language") or "").strip().lower()
    if content_language and html_lang:
        if content_language.split(",")[0].strip().lower().split("-")[0] != html_lang.lower().split("-")[0]:
            findings.append(
                {
                    "check": "2. Content-Language Header",
                    "status": "WARN",
                    "detail": f"Content-Language: {content_language} conflicts with <html lang='{html_lang}'>.",
                    "recommendation": "Align the Content-Language response header with the markup lang attribute.",
                }
            )
        else:
            findings.append(
                {
                    "check": "2. Content-Language Header",
                    "status": "PASS",
                    "detail": f"Content-Language: {content_language} matches <html lang>.",
                    "recommendation": "None.",
                }
            )
    else:
        findings.append(
            {
                "check": "2. Content-Language Header",
                "status": "INFO",
                "detail": "No Content-Language header (optional when <html lang> is set).",
                "recommendation": "None.",
            }
        )

    # Check 3 — hreflang annotations
    alternates: list[tuple[str, str]] = []  # (lang, absolute_url)
    for link in soup.find_all("link", rel=lambda v: v and "alternate" in [x.lower() for x in (v if isinstance(v, list) else [v])]):
        lang = (link.get("hreflang") or "").strip()
        href = (link.get("href") or "").strip()
        if lang and href:
            alternates.append((lang.lower(), urljoin(url, href)))

    metrics["hreflang_count"] = len(alternates)
    invalid_langs = [lang for lang, _ in alternates if lang != "x-default" and not LANG_TAG_RE.match(lang)]
    has_x_default = any(lang == "x-default" for lang, _ in alternates)

    if alternates:
        if invalid_langs:
            findings.append(
                {
                    "check": "3. hreflang Validity",
                    "status": "WARN",
                    "detail": f"Malformed hreflang value(s): {', '.join(invalid_langs)}",
                    "recommendation": "Use valid language tags (en, en-GB, x-default).",
                }
            )
        else:
            findings.append(
                {
                    "check": "3. hreflang Validity",
                    "status": "PASS",
                    "detail": f"{len(alternates)} hreflang alternate(s), all well-formed.",
                    "recommendation": "None.",
                }
            )
        if len(alternates) > 1 and not has_x_default:
            findings.append(
                {
                    "check": "4. x-default Alternate",
                    "status": "WARN",
                    "detail": "Multiple hreflang alternates but no x-default — unknown-language users get no fallback.",
                    "recommendation": "Add <link rel=\"alternate\" hreflang=\"x-default\" href=\"…\">.",
                }
            )
        elif has_x_default:
            findings.append(
                {
                    "check": "4. x-default Alternate",
                    "status": "PASS",
                    "detail": "x-default alternate present.",
                    "recommendation": "None.",
                }
            )
        else:
            findings.append(
                {
                    "check": "4. x-default Alternate",
                    "status": "INFO",
                    "detail": "Only one alternate declared; x-default not required.",
                    "recommendation": "None.",
                }
            )

        # Current page must reference itself in the alternates set
        self_ref = any(_normalize_url(href) == _normalize_url(url) for _, href in alternates)
        findings.append(
            {
                "check": "5. Self-Referencing hreflang",
                "status": "PASS" if self_ref else "FAIL",
                "detail": "Current page is listed among its own hreflang alternates." if self_ref else "Current page URL is missing from its hreflang set — search engines may discard the annotations.",
                "recommendation": "None." if self_ref else "Include a self-referencing <link rel=alternate hreflang=…> pointing at this exact URL.",
            }
        )
    else:
        findings.append(
            {
                "check": "3. hreflang Annotations",
                "status": "INFO",
                "detail": "No hreflang alternates — fine for single-language sites, required for multilingual SEO.",
                "recommendation": "If the site serves multiple languages, add one alternate link per language.",
            }
        )

    # Check 6 — hreflang return links (external fetch, gated)
    if alternates and not getattr(config, "skip_external", False):
        checked = 0
        broken: list[str] = []
        for lang, alt_url in alternates[:MAX_ALTERNATES]:
            if lang == "x-default":
                continue
            alt = await http.get(alt_url)
            checked += 1
            if alt.response is None or alt.response.status_code != 200:
                broken.append(alt_url)
                continue
            try:
                alt_soup = BeautifulSoup(alt.response.content, "lxml")
                back = False
                for link in alt_soup.find_all("link", rel=lambda v: v and "alternate" in [x.lower() for x in (v if isinstance(v, list) else [v])]):
                    href = (link.get("href") or "").strip()
                    if href and _normalize_url(urljoin(alt_url, href)) == _normalize_url(url):
                        back = True
                        break
                if not back:
                    broken.append(alt_url + " (no return link)")
            except Exception as exc:  # noqa: BLE001 — audit modules must never crash
                logger.debug("hreflang return-link parse failed for %s: %s", alt_url, exc)
                broken.append(alt_url + " (unparseable)")
        metrics["alternates_checked"] = checked
        if broken:
            findings.append(
                {
                    "check": "6. hreflang Return Links",
                    "status": "WARN",
                    "detail": f"{len(broken)}/{checked} alternate(s) don't reference this page back: {', '.join(broken[:3])}",
                    "recommendation": "Every hreflang page must list ALL its sibling alternates including itself (reciprocity).",
                }
            )
        else:
            findings.append(
                {
                    "check": "6. hreflang Return Links",
                    "status": "PASS",
                    "detail": f"All {checked} checked alternate(s) reciprocate correctly.",
                    "recommendation": "None.",
                }
            )
    elif alternates:
        findings.append(
            {
                "check": "6. hreflang Return Links",
                "status": "INFO",
                "detail": "Skipped external alternate checks (--skip-external).",
                "recommendation": "Use a crawler to verify hreflang reciprocity across locales.",
            }
        )

    # Check 7 — reading direction sanity for RTL locales
    rtl_langs = {"ar", "he", "fa", "ur", "ps", "sd", "dv", "yi"}
    primary = html_lang.lower().split("-")[0] if html_lang else ""
    if primary in rtl_langs:
        if html_dir != "rtl":
            findings.append(
                {
                    "check": "7. Text Direction (RTL)",
                    "status": "WARN",
                    "detail": f"Language '{html_lang}' is right-to-left but <html dir='{html_dir}'>.",
                    "recommendation": "Add dir=\"rtl\" to <html> for Arabic/Hebrew/Persian/Urdu pages.",
                }
            )
        else:
            findings.append(
                {
                    "check": "7. Text Direction (RTL)",
                    "status": "PASS",
                    "detail": "RTL language with dir=rtl.",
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
        "module": "Internationalization (i18n)",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }
