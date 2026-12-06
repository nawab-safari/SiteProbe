"""Async page crawler and broken link checker module."""

import asyncio
import logging
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from config import AuditConfig
from utils.http import HttpClient


def _is_same_domain(url: str, base_netloc: str) -> bool:
    return urlparse(url).netloc.lower() == base_netloc.lower()


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Crawl internal pages up to max_crawl_pages and check for broken links."""
    start_url = config.target_url
    base_netloc = urlparse(start_url).netloc
    visited: set[str] = set()
    queue: deque[str] = deque([start_url])
    broken_links: list[dict[str, Any]] = []
    crawled_pages: list[dict[str, Any]] = []
    external_links: set[str] = set()

    while queue and len(visited) < config.max_crawl_pages:
        batch: list[str] = []
        while queue and len(visited) + len(batch) < config.max_crawl_pages:
            candidate = queue.popleft().split("#")[0]
            if candidate and candidate not in visited and candidate not in batch:
                batch.append(candidate)

        if not batch:
            break

        for u in batch:
            visited.add(u)

        tasks = [http.get(u) for u in batch]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for page_url, res in zip(batch, results):
            if isinstance(res, Exception):
                broken_links.append({"url": page_url, "status": "ERROR", "detail": str(res)})
                continue
            if res.response is None:
                broken_links.append(
                    {"url": page_url, "status": "ERROR", "detail": res.error or "Request failed"}
                )
                continue

            status_code = res.response.status_code
            crawled_pages.append(
                {
                    "url": page_url,
                    "status": status_code,
                    "elapsed_ms": round(res.elapsed_ms, 1),
                }
            )

            if status_code >= 400:
                broken_links.append(
                    {"url": page_url, "status": status_code, "detail": f"HTTP {status_code}"}
                )
                continue

            content_type = res.response.headers.get("content-type", "")
            if "text/html" not in content_type.lower():
                continue

            soup = BeautifulSoup(res.response.text, "lxml")
            for anchor in soup.find_all("a", href=True):
                href = anchor["href"].strip()
                if not href or href.startswith(("mailto:", "tel:", "javascript:", "#")):
                    continue
                abs_url = urljoin(page_url, href).split("#")[0]
                parsed = urlparse(abs_url)
                if parsed.scheme not in ("http", "https"):
                    continue
                if _is_same_domain(abs_url, base_netloc):
                    if abs_url not in visited:
                        queue.append(abs_url)
                else:
                    external_links.add(abs_url)

    findings: list[dict[str, str]] = [
        {
            "check": "Pages Crawled",
            "status": "PASS" if crawled_pages else "FAIL",
            "detail": f"Crawled {len(crawled_pages)} internal page(s), found {len(external_links)} external link(s).",
            "recommendation": "None." if crawled_pages else "Ensure target URL is reachable.",
        }
    ]

    if broken_links:
        sample = ", ".join(f"{b['url']} ({b['status']})" for b in broken_links[:3])
        findings.append(
            {
                "check": "Broken Links",
                "status": "FAIL",
                "detail": f"Found {len(broken_links)} broken link(s): {sample}",
                "recommendation": "Fix or remove broken internal URLs.",
            }
        )
    else:
        findings.append(
            {
                "check": "Broken Links",
                "status": "PASS",
                "detail": "No broken internal links detected.",
                "recommendation": "None.",
            }
        )

    score = 100 if not broken_links and crawled_pages else (50 if crawled_pages else 0)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Crawler & Broken Links",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": {
            "pages_crawled": len(crawled_pages),
            "broken_links_count": len(broken_links),
            "external_links_count": len(external_links),
            "broken_links": broken_links,
        },
    }
