"""Configuration for SiteProbe audits."""

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": (
        "SiteProbe/1.0 (+https://github.com/nawab-safari/SiteProbe; "
        "Website Audit CLI)"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/webp,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
}

DEFAULT_TIMEOUT: float = 15.0
DEFAULT_MAX_CRAWL_PAGES: int = 25
DEFAULT_MAX_CONCURRENCY: int = 10
BASE_DIR: Path = Path(__file__).resolve().parent
DEFAULT_REPORT_DIR: Path = BASE_DIR / "reports"


def normalize_url(url: str) -> str:
    """Ensure the target URL has a valid HTTP/HTTPS scheme."""
    url = url.strip()
    if not url:
        raise ValueError("Target URL cannot be empty.")
    if any(ch.isspace() for ch in url):
        raise ValueError(f"Target URL contains whitespace: {url!r}")
    parsed = urlparse(url)
    if not parsed.scheme:
        url = f"https://{url}"
        parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid target URL: {url}")
    return url


@dataclass
class AuditConfig:
    """Runtime configuration for a SiteProbe audit session."""

    target_url: str
    headers: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_HEADERS))
    timeout: float = DEFAULT_TIMEOUT
    max_crawl_pages: int = DEFAULT_MAX_CRAWL_PAGES
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    verify_ssl: bool = True
    follow_redirects: bool = True
    report_dir: Path = DEFAULT_REPORT_DIR
    report_formats: list[str] = field(default_factory=lambda: ["html", "json"])
    verbose: bool = False
    active: bool = False
    ignore_robots: bool = False
    psi_api_key: str | None = None
    skip_external: bool = False

    def __post_init__(self) -> None:
        self.target_url = normalize_url(self.target_url)
        self.report_dir = Path(self.report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    @property
    def display_url(self) -> str:
        """Target URL with any userinfo masked — safe for banners/reports/logs."""
        parsed = urlparse(self.target_url)
        if parsed.username or parsed.password:
            host = parsed.hostname or ""
            netloc = f"***@{host}"
            if parsed.port:
                netloc = f"***@{host}:{parsed.port}"
            return parsed._replace(netloc=netloc).geturl()
        return self.target_url
