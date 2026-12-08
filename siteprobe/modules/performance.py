"""Performance & Core Web Vitals audit module with scorecard output."""

import asyncio
import logging
import os
import time
from typing import Any
from urllib.parse import quote_plus, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

PAGESPEED_API = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
FONT_EXTENSIONS = (".woff", ".woff2", ".ttf", ".otf", ".eot")
MAX_ASSET_CACHE_CHECKS = 6


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit TTFB, size, compression, caching, resources, and Core Web Vitals."""
    url = config.target_url
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    # --- Check 1: TTFB (Time to First Byte) via httpx streaming ---
    ttfb_ms: float | None = None
    try:
        start = time.perf_counter()
        async with http.client.stream("GET", url) as stream_resp:
            ttfb_ms = (time.perf_counter() - start) * 1000.0
            await stream_resp.aread()
        metrics["ttfb_ms"] = round(ttfb_ms, 1)
    except httpx.HTTPError as exc:
        logger.debug("TTFB stream request failed: %s", exc)

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Performance check failed for %s: %s", url, timed.error)
        return {
            "module": "Performance & Loading",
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
    headers = resp.headers
    body_bytes = resp.content
    decoded_kb = round(len(body_bytes) / 1024.0, 1)
    raw_downloaded = getattr(resp, "num_bytes_downloaded", len(body_bytes))
    transferred_kb = round(raw_downloaded / 1024.0, 1)
    compression_ratio = (
        round((1 - raw_downloaded / len(body_bytes)) * 100, 1) if body_bytes else 0.0
    )
    content_encoding = (headers.get("Content-Encoding") or "").lower()
    metrics["page_size_kb_decoded"] = decoded_kb
    metrics["page_size_kb_transferred"] = transferred_kb
    metrics["compression_ratio_pct"] = compression_ratio
    metrics["content_encoding"] = content_encoding or "none"
    if ttfb_ms is None:
        ttfb_ms = timed.elapsed_ms
        metrics["ttfb_ms"] = round(ttfb_ms, 1)

    ttfb_value = round(ttfb_ms, 1)
    if ttfb_value <= 800:
        _add_check(findings, "1. TTFB", "PASS", f"{ttfb_value} ms (good <800 ms)", "None.")
    elif ttfb_value <= 1800:
        _add_check(findings, "1. TTFB", "WARN", f"{ttfb_value} ms (needs improvement <800 ms; poor >1800 ms)", "Optimize server processing; enable full-page caching or a CDN.")
    else:
        _add_check(findings, "1. TTFB", "FAIL", f"{ttfb_value} ms (poor >1800 ms)", "Investigate backend latency; add caching layers and a CDN.")

    # --- Check 2: Page size ---
    metrics["page_size_kb"] = decoded_kb
    if decoded_kb <= 100:
        _add_check(findings, "2. Page Size", "PASS", f"HTML {decoded_kb} KB decoded / {transferred_kb} KB transferred (good <100 KB)", "None.")
    elif decoded_kb <= 300:
        _add_check(findings, "2. Page Size", "WARN", f"HTML {decoded_kb} KB decoded / {transferred_kb} KB transferred (needs improvement <100 KB; poor >300 KB)", "Minify HTML and inline critical CSS only.")
    else:
        _add_check(findings, "2. Page Size", "FAIL", f"HTML {decoded_kb} KB decoded (poor >300 KB)", "Strip bloat (frameworks, inline data); enable compression and streaming.")

    # --- Check 3: Google PageSpeed Insights (LCP, FID/INP, CLS, Speed Index, TTI) ---
    psi_skipped = getattr(config, "skip_external", False)
    if psi_skipped:
        _add_psi_unavailable(findings, "Skipped external PageSpeed Insights call (--skip-external).")
        psi_resp = None
        psi_key = None
    else:
        psi_key = config.psi_api_key or os.environ.get("GOOGLE_PSI_KEY")
        psi_url = f"{PAGESPEED_API}?url={quote_plus(url)}&strategy=mobile"
        if psi_key:
            psi_url += f"&key={quote_plus(psi_key)}"
        psi_resp = await http.get(psi_url)
    psi_source = "Google PageSpeed Insights (mobile)" + ("" if psi_key else " — no API key (low quota)")
    if psi_skipped:
        pass  # finding already recorded above
    elif psi_resp is not None and psi_resp.response is not None and psi_resp.response.status_code == 200:
        try:
            psi = psi_resp.response.json()
            lighthouse = psi.get("lighthouseResult", {})
            audits = lighthouse.get("audits", {})
            perf_score = lighthouse.get("categories", {}).get("performance", {}).get("score")
            lcp = audits.get("largest-contentful-paint", {}).get("displayValue", "N/A")
            lcp_ms = audits.get("largest-contentful-paint", {}).get("numericValue")
            fid = (
                audits.get("first-input-delay", {}).get("displayValue")
                or audits.get("max-potential-fid", {}).get("displayValue")
                or "N/A"
            )
            cls_val = audits.get("cumulative-layout-shift", {}).get("displayValue", "N/A")
            cls_num = audits.get("cumulative-layout-shift", {}).get("numericValue")
            speed_index = audits.get("speed-index", {}).get("displayValue", "N/A")
            tti = audits.get("interactive", {}).get("displayValue", "N/A")
            score_100 = round(perf_score * 100) if perf_score is not None else None
            metrics["psi"] = {
                "score": score_100,
                "LCP": lcp,
                "FID": fid,
                "CLS": cls_val,
                "Speed Index": speed_index,
                "TTI": tti,
            }
            cwv_detail = (
                f"Lighthouse {score_100}/100 | LCP {lcp} (good ≤2.5s) | FID/Max FID {fid} (good ≤100ms) | "
                f"CLS {cls_val} (good ≤0.1) | Speed Index {speed_index} (good ≤3.4s) | TTI {tti} (good ≤3.8s) [{psi_source}]"
            )
            if score_100 is None:
                _add_check(findings, "3. PageSpeed Insights", "WARN", f"No Lighthouse score returned. [{psi_source}]", "Run Lighthouse manually; check the PSI API response.")
            elif score_100 >= 90:
                _add_check(findings, "3. PageSpeed Insights", "PASS", cwv_detail, "None.")
            elif score_100 >= 50:
                _add_check(findings, "3. PageSpeed Insights", "WARN", cwv_detail, "Reduce unused JS, optimize images, preconnect to origins, enable caching.")
            else:
                _add_check(findings, "3. PageSpeed Insights", "FAIL", cwv_detail, "Major optimization needed: critical-path CSS, code splitting, image compression, server caching.")
            if lcp_ms is not None and lcp_ms > 4000:
                _add_check(findings, "3b. LCP Threshold", "FAIL", f"LCP {lcp} (poor >4.0s)", "Optimize the largest above-the-fold element: preload, compress, CDN, SSR.")
            if cls_num is not None and cls_num > 0.25:
                _add_check(findings, "3c. CLS Threshold", "FAIL", f"CLS {cls_val} (poor >0.25)", "Set explicit width/height on media; avoid inserting content above existing nodes.")
        except Exception as exc:  # noqa: BLE001 — audit modules must never crash
            logger.debug("PageSpeed parse error: %s", exc)
            _add_psi_unavailable(findings, f"Failed to parse PageSpeed response ({exc}).")
    elif not psi_skipped:
        status = psi_resp.response.status_code if (psi_resp is not None and psi_resp.response is not None) else "unreachable"
        _add_psi_unavailable(findings, f"PSI API returned {status} (quota/network). Pass --psi-key or set GOOGLE_PSI_KEY.")

    soup = BeautifulSoup(body_bytes, "lxml")

    # --- Check 4: Resource count ---
    scripts = soup.find_all("script", src=True)
    css_links = [l for l in soup.find_all("link", href=True) if "stylesheet" in [r.lower() for r in (l.get("rel") or [""])]]
    images = soup.find_all("img")
    font_urls = set()
    for link in soup.find_all("link", href=True):
        href = link["href"].lower()
        if _href_has_font(href) or href.endswith(FONT_EXTENSIONS):
            font_urls.add(href)
    for style in soup.find_all("style"):
        font_urls.update(f"inline-font-face:{i}" for i, _ in enumerate(style.get_text().split("@font-face")[1:]))
    metrics["resources"] = {
        "js": len(scripts),
        "css": len(css_links),
        "images": len(images),
        "fonts": len(font_urls),
    }
    res_detail = (
        f"JS {len(scripts)} (good ≤10) | CSS {len(css_links)} (good ≤10) | "
        f"images {len(images)} (good ≤30) | fonts {len(font_urls)} (good ≤6)"
    )
    if len(scripts) <= 10 and len(css_links) <= 10 and len(images) <= 30 and len(font_urls) <= 6:
        _add_check(findings, "4. Resource Count", "PASS", res_detail, "None.")
    elif len(scripts) <= 20 and len(images) <= 60:
        _add_check(findings, "4. Resource Count", "WARN", res_detail, "Bundle/split JS, audit CSS usage, lazy-load below-fold images.")
    else:
        _add_check(findings, "4. Resource Count", "FAIL", res_detail, "Too many resources: aggressively bundle JS/CSS and remove unused assets.")

    # --- Check 5: Render-blocking resources in <head> ---
    head = soup.find("head")
    blocking_js = 0
    blocking_css = 0
    if head:
        for script in head.find_all("script", src=True):
            script_type = (script.get("type") or "").lower()
            if script.has_attr("async") or script.has_attr("defer") or script_type == "module":
                continue
            blocking_js += 1
        for link in head.find_all("link", href=True):
            rels = [r.lower() for r in (link.get("rel") or [])]
            media = (link.get("media") or "all").lower()
            if "stylesheet" in rels and media in ("all", "screen", ""):
                blocking_css += 1
    metrics["render_blocking"] = {"js": blocking_js, "css": blocking_css}
    rb_total = blocking_js + blocking_css
    rb_detail = f"{blocking_js} blocking JS | {blocking_css} blocking CSS in <head> (good 0)"
    if rb_total == 0:
        _add_check(findings, "5. Render-Blocking Resources", "PASS", rb_detail, "None.")
    elif rb_total <= 3:
        _add_check(findings, "5. Render-Blocking Resources", "WARN", rb_detail, "Add async/defer to head scripts; inline critical CSS.")
    else:
        _add_check(findings, "5. Render-Blocking Resources", "FAIL", rb_detail, "Add async/defer (or type=module) to head scripts; inline critical CSS and defer the rest.")

    # --- Check 6: Lazy loading on images ---
    total_imgs = len(images)
    lazy_imgs = sum(1 for img in images if (img.get("loading") or "").lower() == "lazy")
    lazy_pct = round((lazy_imgs / total_imgs) * 100, 1) if total_imgs else 100.0
    metrics["images_lazy_pct"] = lazy_pct
    metrics["images_lazy"] = lazy_imgs
    if total_imgs <= 4:
        _add_check(findings, "6. Lazy Loading", "PASS", f"{lazy_imgs}/{total_imgs} images lazy (≤4 images; not critical)", "None.")
    elif lazy_pct >= 50:
        _add_check(findings, "6. Lazy Loading", "PASS", f"{lazy_imgs}/{total_imgs} images use loading=\"lazy\" ({lazy_pct}%, good ≥50%)", "None.")
    else:
        _add_check(findings, "6. Lazy Loading", "WARN", f"Only {lazy_imgs}/{total_imgs} images use loading=\"lazy\" ({lazy_pct}%)", "Add loading=\"lazy\" to below-the-fold <img> tags.")

    # --- Check 7: Compression (gzip/br Content-Encoding) ---
    if content_encoding in ("gzip", "br", "deflate", "zstd"):
        compression_note = f"{compression_ratio}% smaller than decoded" if compression_ratio is not None else "ratio unknown"
        _add_check(findings, "7. Compression", "PASS", f"Content-Encoding: {content_encoding} — {compression_note}", "None.")
    else:
        _add_check(findings, "7. Compression", "WARN", f"No Content-Encoding (decoded {decoded_kb} KB)", "Enable gzip or Brotli compression on the web server.")

    # --- Check 8: Caching headers on assets (Cache-Control, ETag, Last-Modified) ---
    asset_urls: list[str] = []
    for script in scripts:
        asset_urls.append(urljoin(url, script["src"].strip()))
    for link in css_links:
        asset_urls.append(urljoin(url, link["href"].strip()))
    asset_urls = asset_urls[:MAX_ASSET_CACHE_CHECKS]
    cache_ok = 0
    cache_details: list[str] = []
    for asset_url in asset_urls:
        head_resp = await http.head(asset_url)
        if head_resp.response is not None and head_resp.response.status_code == 200:
            ah = head_resp.response.headers
            has_cache = bool(ah.get("Cache-Control") or ah.get("ETag") or ah.get("Last-Modified"))
            cache_ok += 1 if has_cache else 0
            cache_details.append(f"{asset_url.rsplit('/', 1)[-1]}: {'cached' if has_cache else 'no-cache-headers'}")
    metrics["asset_cache_headers"] = cache_details
    if not asset_urls:
        _add_check(findings, "8. Caching Headers on Assets", "INFO", "No JS/CSS assets to check.", "None.")
    else:
        pct = round(cache_ok / len(asset_urls) * 100, 1)
        if pct >= 80:
            _add_check(findings, "8. Caching Headers on Assets", "PASS", f"{cache_ok}/{len(asset_urls)} assets carry caching headers ({pct}%)", "None.")
        elif pct >= 40:
            _add_check(findings, "8. Caching Headers on Assets", "WARN", f"Only {cache_ok}/{len(asset_urls)} assets carry caching headers ({pct}%)", "Add Cache-Control/ETag/Last-Modified for static assets.")
        else:
            _add_check(findings, "8. Caching Headers on Assets", "FAIL", f"Only {cache_ok}/{len(asset_urls)} assets carry caching headers ({pct}%)", "Configure long-lived Cache-Control with validators for all static assets.")

    # --- Check 9: CDN detection (Cloudflare, Fastly, AWS CloudFront) ---
    cdn = _detect_cdn(headers)
    metrics["cdn"] = cdn or "none"
    if cdn:
        _add_check(findings, "9. CDN Detection", "PASS", f"CDN detected: {cdn}", "None.")
    else:
        _add_check(findings, "9. CDN Detection", "INFO", "No CDN detected from response headers", "Consider a CDN (Cloudflare, Fastly, CloudFront) for global latency.")

    # --- Check 10: DNS lookup time (dnspython) ---
    dns_ms: float | None = None
    try:
        import dns.resolver

        start = time.perf_counter()
        await asyncio.to_thread(dns.resolver.resolve, hostname, "A")
        dns_ms = (time.perf_counter() - start) * 1000.0
        metrics["dns_lookup_ms"] = round(dns_ms, 1)
    except Exception as exc:  # noqa: BLE001 — audit modules must never crash
        logger.debug("DNS lookup failed: %s", exc)

    if dns_ms is None:
        _add_check(findings, "10. DNS Lookup Time", "INFO", "dnspython lookup failed or unavailable", "Check system resolver or network connectivity.")
    elif dns_ms <= 50:
        _add_check(findings, "10. DNS Lookup Time", "PASS", f"{dns_ms:.1f} ms (good <50 ms)", "None.")
    elif dns_ms <= 150:
        _add_check(findings, "10. DNS Lookup Time", "PASS", f"{dns_ms:.1f} ms (acceptable <150 ms)", "None.")
    elif dns_ms <= 300:
        _add_check(findings, "10. DNS Lookup Time", "WARN", f"{dns_ms:.1f} ms (slow >150 ms)", "Use faster DNS providers or reduce DNS lookups (preconnect, DNS-prefetch).")
    else:
        _add_check(findings, "10. DNS Lookup Time", "FAIL", f"{dns_ms:.1f} ms (poor >300 ms)", "Switch to a low-latency DNS provider; add preconnect/dns-prefetch hints.")

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Performance & Loading",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


def _href_has_font(href: str) -> bool:
    return any(host in href for host in ("fonts.gstatic.com", "fonts.googleapis.com", "use.typekit.net"))


def _add_check(findings: list[dict[str, str]], check: str, status: str, detail: str, recommendation: str) -> None:
    findings.append(
        {
            "check": check,
            "status": status,
            "detail": detail,
            "recommendation": recommendation,
        }
    )


def _add_psi_unavailable(findings: list[dict[str, str]], reason: str) -> None:
    findings.append(
        {
            "check": "3. PageSpeed Insights",
            "status": "WARN",
            "detail": reason,
            "recommendation": "Run PageSpeed Insights manually with a Google API key (--psi-key or GOOGLE_PSI_KEY).",
        }
    )


def _detect_cdn(headers: Any) -> str | None:
    """Detect CDN providers from response headers."""
    haystack = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    checks = [
        ("Cloudflare", ("cf-ray", "server: cloudflare", "cf-cache-status")),
        ("Fastly", ("x-served-by", "x-fastly-request-id", "fastly")),
        ("AWS CloudFront", ("x-amz-cf-id", "x-amz-cf-pop", "cloudfront")),
        ("Akamai", ("x-akamai", "akamai")),
        ("Vercel", ("x-vercel-id", "server: vercel")),
    ]
    for name, needles in checks:
        if any(needle in haystack for needle in needles):
            return name
    server = (headers.get("Server") or "").lower()
    if "amazons3" in server or "cloudfront" in server:
        return "AWS CloudFront"
    return None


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
