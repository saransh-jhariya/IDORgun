"""Async HTTP client wrapper with scope enforcement and rate limiting.

This module provides the transport layer used by every AuthBypass command
that makes outbound requests.  It wraps :mod:`httpx` with:

* **Scope enforcement** — requests to URLs outside the project scope are
  blocked before they leave the process.
* **Token-bucket rate limiting** — configurable requests-per-minute cap
  that avoids tripping target WAFs and respects testing agreements.
* **Auth injection** — transparently adds the correct header from an
  :class:`~authbypass.models.AuthContext`.
"""

from __future__ import annotations

import asyncio
import time
from fnmatch import fnmatch
from urllib.parse import urlparse

import httpx

from authbypass.models import (
    AuthContext,
    CapturedRequest,
    CapturedResponse,
    RequestResponsePair,
    TestingConfig,
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ScopeViolationError(Exception):
    """Raised when a request targets a URL outside the allowed scope."""

    def __init__(self, url: str) -> None:
        self.url = url
        super().__init__(f"URL is out of scope: {url}")


# ---------------------------------------------------------------------------
# Scope enforcement
# ---------------------------------------------------------------------------


class ScopeEnforcer:
    """Check URLs against allowed / excluded glob patterns."""

    def __init__(
        self,
        allowed: list[str],
        excluded: list[str] | None = None,
    ) -> None:
        self._allowed = allowed
        self._excluded = excluded or []

    def is_in_scope(self, url: str) -> bool:
        """Return ``True`` when *url* matches at least one allowed pattern
        and does **not** match any excluded pattern.
        """
        for pattern in self._excluded:
            if fnmatch(url, pattern):
                return False

        for pattern in self._allowed:
            if fnmatch(url, pattern):
                return True

        return False

    def enforce(self, url: str) -> None:
        """Raise :class:`ScopeViolationError` if *url* is out of scope."""
        if not self.is_in_scope(url):
            raise ScopeViolationError(url)


# ---------------------------------------------------------------------------
# Token-bucket rate limiter
# ---------------------------------------------------------------------------


class RateLimiter:
    """Simple async token-bucket rate limiter.

    Parameters
    ----------
    rpm:
        Maximum requests per minute.
    """

    def __init__(self, rpm: int) -> None:
        self._interval = 60.0 / max(rpm, 1)
        self._last: float = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a request slot is available."""
        async with self._lock:
            now = time.monotonic()
            wait = self._interval - (now - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()


# ---------------------------------------------------------------------------
# Main client
# ---------------------------------------------------------------------------


class AuthBypassClient:
    """Async HTTP client for AuthBypass testing workflows.

    Wraps :class:`httpx.AsyncClient` with scope checking, rate limiting,
    and automatic auth-header injection.

    Parameters
    ----------
    config:
        Testing settings (concurrency, rate limit, etc.).
    scope_allowed:
        URL glob patterns that are in scope.
    scope_excluded:
        URL glob patterns that are explicitly out of scope.
    timeout:
        Per-request timeout in seconds.
    """

    def __init__(
        self,
        config: TestingConfig,
        scope_allowed: list[str],
        scope_excluded: list[str] | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._config = config
        self._scope = ScopeEnforcer(scope_allowed, scope_excluded)
        self._limiter = RateLimiter(config.rate_limit)
        self._client = httpx.AsyncClient(
            http2=True,
            timeout=timeout,
            follow_redirects=True,
        )

    # -- async context manager ---------------------------------------------

    async def __aenter__(self) -> "AuthBypassClient":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> None:
        await self.close()

    async def close(self) -> None:
        """Shut down the underlying httpx client."""
        await self._client.aclose()

    # -- request -----------------------------------------------------------

    async def send_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        auth: AuthContext | None = None,
    ) -> RequestResponsePair:
        """Send an HTTP request with scope and rate-limit enforcement.

        Returns a fully populated :class:`RequestResponsePair`.
        """
        self._scope.enforce(url)
        await self._limiter.acquire()

        req_headers: dict[str, str] = dict(headers) if headers else {}
        auth_name: str | None = None

        if auth is not None:
            hdr_name, hdr_value = auth.header_pair()
            req_headers[hdr_name] = hdr_value
            auth_name = auth.name

        t0 = time.monotonic()
        response = await self._client.request(
            method=method.upper(),
            url=url,
            headers=req_headers,
            content=body,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        captured_req = CapturedRequest(
            method=method,
            url=url,
            headers=req_headers,
            body=body,
            auth_context_name=auth_name,
        )

        resp_headers = {k: v for k, v in response.headers.items()}
        captured_resp = CapturedResponse(
            status_code=response.status_code,
            headers=resp_headers,
            body=response.text,
            elapsed_ms=round(elapsed_ms, 2),
        )

        return RequestResponsePair(request=captured_req, response=captured_resp)
