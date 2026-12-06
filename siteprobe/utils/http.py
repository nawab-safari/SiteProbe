"""Shared async HTTP client session using httpx."""

import time
import types
from dataclasses import dataclass
from typing import Any, Self

import httpx
from config import AuditConfig


@dataclass
class TimedResponse:
    """Wrapper holding an httpx.Response and elapsed time in milliseconds."""

    response: httpx.Response | None
    elapsed_ms: float
    error: str | None = None


class HttpClient:
    """Async HTTP client session shared across SiteProbe modules."""

    def __init__(self, config: AuditConfig) -> None:
        self.config = config
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> Self:
        self._client = httpx.AsyncClient(
            headers=self.config.headers,
            timeout=httpx.Timeout(self.config.timeout),
            verify=self.config.verify_ssl,
            follow_redirects=self.config.follow_redirects,
            limits=httpx.Limits(
                max_connections=self.config.max_concurrency * 2,
                max_keepalive_connections=self.config.max_concurrency,
            ),
        )
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: types.TracebackType | None,
    ) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            raise RuntimeError(
                "HttpClient must be used inside an 'async with' block."
            )
        return self._client

    async def get(self, url: str, **kwargs: Any) -> TimedResponse:
        """Perform an async GET request and measure response time."""
        start = time.perf_counter()
        try:
            resp = await self.client.get(url, **kwargs)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=resp, elapsed_ms=elapsed_ms)
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=None, elapsed_ms=elapsed_ms, error=str(exc))

    async def post(self, url: str, **kwargs: Any) -> TimedResponse:
        """Perform an async POST request and measure response time."""
        start = time.perf_counter()
        try:
            resp = await self.client.post(url, **kwargs)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=resp, elapsed_ms=elapsed_ms)
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=None, elapsed_ms=elapsed_ms, error=str(exc))

    async def head(self, url: str, **kwargs: Any) -> TimedResponse:
        """Perform an async HEAD request and measure response time."""
        start = time.perf_counter()
        try:
            resp = await self.client.head(url, **kwargs)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=resp, elapsed_ms=elapsed_ms)
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return TimedResponse(response=None, elapsed_ms=elapsed_ms, error=str(exc))
