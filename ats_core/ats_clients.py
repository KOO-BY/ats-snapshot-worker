"""Async ATS API clients, input/cursor validators, and concurrency profiles.

Internal modules in shared/ats_core MUST use relative imports only.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import time
from typing import Any, Literal

import httpx

logger = logging.getLogger(__name__)

ALLOWED_ATS: frozenset[str] = frozenset({"greenhouse", "ashby", "lever"})
ALLOWED_REGIONS: frozenset[str] = frozenset({"us", "eu"})
ALLOWED_ATS_HOSTS: frozenset[str] = frozenset(
    {
        "boards-api.greenhouse.io",
        "api.ashbyhq.com",
        "api.lever.co",
        "api.eu.lever.co",
    }
)

# Strict raw-string patterns (\A...\Z prevents trailing newline bypass in re.fullmatch)
SLUG_RE = re.compile(r"\A(?!.*\.\.)[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}\Z")
JOB_ID_RE = re.compile(r"\A(?!.*\.\.)[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")
CURSOR_STORE_NAME_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
CURSOR_KEY_RE = re.compile(r"\A(?!.*\.\.)[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")

PROFILE_CONFIGS: dict[str, dict[str, Any]] = {
    "worker": {
        "gh_concurrency": 12,
        "ashby_concurrency": 10,
        "lever_delay_seconds": 1.0,
        "max_response_bytes": 50_000_000,
    },
    "actor": {
        "gh_concurrency": 2,
        "ashby_concurrency": 1,
        "lever_delay_seconds": 1.0,
        "max_response_bytes": 25_000_000,
    },
}

DEFAULT_USER_AGENT = "ATSCareerJobsAPI/0.1 (+whitehat-public-ats)"
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})


class ResponseTooLargeError(Exception):
    """Raised when an upstream HTTP response exceeds max_response_bytes."""

    def __init__(self, url: str, max_bytes: int, received_bytes: int) -> None:
        self.url = url
        self.max_bytes = max_bytes
        self.received_bytes = received_bytes
        super().__init__(
            f"Response from {url} exceeded max_response_bytes={max_bytes} "
            f"(received {received_bytes} bytes)"
        )


class ATSClientError(Exception):
    """Raised on non-recoverable upstream ATS HTTP or transport failures."""

    def __init__(self, url: str, status_code: int | None, message: str) -> None:
        self.url = url
        self.status_code = status_code
        self.message = message
        super().__init__(f"ATS request failed [{status_code}] {url}: {message}")


def validate_ats(ats: str) -> str:
    """Validate raw ATS identifier without prior stripping."""
    if not isinstance(ats, str) or ats not in ALLOWED_ATS:
        raise ValueError(f"Invalid ats={ats!r}; expected one of {sorted(ALLOWED_ATS)}")
    return ats


def validate_region(region: str) -> str:
    """Validate raw region identifier without prior stripping."""
    if not isinstance(region, str) or region not in ALLOWED_REGIONS:
        raise ValueError(f"Invalid region={region!r}; expected one of {sorted(ALLOWED_REGIONS)}")
    return region


def validate_slug(slug: str) -> str:
    """Validate raw company board slug against RFC 3986 traversal/newline injection."""
    if not isinstance(slug, str) or SLUG_RE.fullmatch(slug) is None:
        raise ValueError(f"Invalid company slug={slug!r}")
    return slug


def validate_job_id(job_id: str) -> str:
    """Validate raw ATS job ID against path traversal/newline injection."""
    if not isinstance(job_id, str) or JOB_ID_RE.fullmatch(job_id) is None:
        raise ValueError(f"Invalid job_id={job_id!r}")
    return job_id


def validate_cursor_store_name(store_name: str) -> str:
    """Validate raw Apify Cloud Named KV Store name (max 63, [a-z0-9-])."""
    if not isinstance(store_name, str) or CURSOR_STORE_NAME_RE.fullmatch(store_name) is None:
        raise ValueError(
            f"Invalid cursorStoreName={store_name!r}; must match Apify Named KV rules (1-63 lowercase alnum/hyphen)"
        )
    return store_name


def validate_cursor_key(cursor_key: str) -> str:
    """Validate raw cursor key against traversal/newline injection."""
    if not isinstance(cursor_key, str) or CURSOR_KEY_RE.fullmatch(cursor_key) is None:
        raise ValueError(f"Invalid cursorKey={cursor_key!r}")
    return cursor_key


def api_slug_for_request(ats: str, slug: str) -> str:
    """Return upstream URL slug respecting verified case-sensitivity contracts.

    Phase 0-1 live verification (2026-12-20):
    - greenhouse: case-insensitive -> lowercase
    - ashby: case-insensitive -> lowercase
    - lever (US & EU): CASE-SENSITIVE -> preserve raw validated api_slug
    """
    ats_v = validate_ats(ats)
    slug_v = validate_slug(slug)
    if ats_v == "lever":
        return slug_v
    return slug_v.lower()


def lever_host_for_region(region: str) -> str:
    """Return Lever API hostname for the validated region."""
    region_v = validate_region(region)
    return "api.eu.lever.co" if region_v == "eu" else "api.lever.co"


def build_board_url(
    ats: str,
    slug: str,
    *,
    region: str = "us",
    include_content: bool = True,
    include_compensation: bool = True,
) -> str:
    """Build validated public ATS job board listing URL."""
    ats_v = validate_ats(ats)
    req_slug = api_slug_for_request(ats_v, slug)
    if ats_v == "greenhouse":
        suffix = "?content=true" if include_content else ""
        return f"https://boards-api.greenhouse.io/v1/boards/{req_slug}/jobs{suffix}"
    if ats_v == "ashby":
        flag = "true" if include_compensation else "false"
        return f"https://api.ashbyhq.com/posting-api/job-board/{req_slug}?includeCompensation={flag}"
    host = lever_host_for_region(region)
    return f"https://{host}/v0/postings/{req_slug}?mode=json"


def build_single_job_url(
    ats: str,
    slug: str,
    job_id: str,
    *,
    region: str = "us",
) -> str:
    """Build validated public ATS single-job endpoint URL (Greenhouse/Lever only)."""
    ats_v = validate_ats(ats)
    req_slug = api_slug_for_request(ats_v, slug)
    job_id_v = validate_job_id(job_id)
    if ats_v == "greenhouse":
        return f"https://boards-api.greenhouse.io/v1/boards/{req_slug}/jobs/{job_id_v}"
    if ats_v == "lever":
        host = lever_host_for_region(region)
        return f"https://{host}/v0/postings/{req_slug}/{job_id_v}?mode=json"
    raise ValueError("Ashby does not expose a public single-job endpoint; fetch board instead")


class ATSClient:
    """Async HTTP client for public Greenhouse, Ashby, and Lever APIs."""

    def __init__(
        self,
        profile: Literal["worker", "actor"] = "worker",
        transport: httpx.AsyncBaseTransport | None = None,
        max_response_bytes: int | None = None,
        timeout: float = 15.0,
        lever_delay_seconds: float | None = None,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.5,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if profile not in PROFILE_CONFIGS:
            raise ValueError(f"Invalid profile={profile!r}; expected 'worker' or 'actor'")
        cfg = PROFILE_CONFIGS[profile]
        self._profile = profile
        self._gh_concurrency: int = cfg["gh_concurrency"]
        self._ashby_concurrency: int = cfg["ashby_concurrency"]
        self._lever_delay_seconds: float = (
            float(cfg["lever_delay_seconds"]) if lever_delay_seconds is None else float(lever_delay_seconds)
        )
        self._max_response_bytes: int = (
            int(cfg["max_response_bytes"]) if max_response_bytes is None else int(max_response_bytes)
        )
        if self._max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        self._max_retries = max(0, int(max_retries))
        self._backoff_base_seconds = max(0.0, float(backoff_base_seconds))

        self._gh_sem = asyncio.Semaphore(self._gh_concurrency)
        self._ashby_sem = asyncio.Semaphore(self._ashby_concurrency)
        self._lever_locks: dict[str, asyncio.Lock] = {
            "api.lever.co": asyncio.Lock(),
            "api.eu.lever.co": asyncio.Lock(),
        }
        self._lever_last_call: dict[str, float] = {
            "api.lever.co": 0.0,
            "api.eu.lever.co": 0.0,
        }

        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(timeout),
            follow_redirects=True,
            headers={
                "User-Agent": user_agent,
                "Accept": "application/json",
            },
            event_hooks={"request": [self._validate_request_url]},
        )

    async def _validate_request_url(self, request: httpx.Request) -> None:
        """Enforce HTTPS, default port 443, no userinfo, and official ATS host allowlist."""
        scheme = (request.url.scheme or "").lower()
        host = (request.url.host or "").lower()
        port = request.url.port
        has_userinfo = bool(request.url.userinfo)
        if scheme != "https" or host not in ALLOWED_ATS_HOSTS or port not in (None, 443) or has_userinfo:
            logger.warning(
                "Blocked disallowed ATS request URL (scheme=%s, host=%s, port=%s, has_userinfo=%s)",
                scheme,
                host,
                port,
                has_userinfo,
            )
            raise ATSClientError(
                f"{scheme}://{host}" if host else "",
                None,
                f"Blocked disallowed ATS request target (scheme={scheme!r}, host={host!r}, port={port!r}, has_userinfo={has_userinfo})",
            )

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def max_response_bytes(self) -> int:
        return self._max_response_bytes

    @property
    def gh_concurrency(self) -> int:
        return self._gh_concurrency

    @property
    def ashby_concurrency(self) -> int:
        return self._ashby_concurrency

    @property
    def lever_delay_seconds(self) -> float:
        return self._lever_delay_seconds

    @property
    def lever_hosts(self) -> tuple[str, ...]:
        return tuple(self._lever_locks.keys())

    async def __aenter__(self) -> ATSClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _parse_retry_after(self, value: str | None) -> float | None:
        if not value:
            return None
        try:
            delay = float(value.strip())
        except ValueError:
            return None
        if not math.isfinite(delay):
            return None
        return max(0.0, min(delay, 5.0))

    async def _stream_json(self, url: str) -> tuple[int, Any]:
        last_error: str | None = None
        last_status: int | None = None

        for attempt in range(self._max_retries + 1):
            retry_delay: float | None = None
            try:
                async with self._client.stream("GET", url) as resp:
                    last_status = resp.status_code

                    if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                        retry_delay = self._parse_retry_after(resp.headers.get("retry-after"))
                        if retry_delay is None:
                            retry_delay = self._backoff_base_seconds * (2**attempt)
                        last_error = f"HTTP {resp.status_code}"
                    elif resp.status_code in (404, 410):
                        return resp.status_code, None
                    elif resp.status_code >= 400:
                        raise ATSClientError(url, resp.status_code, f"HTTP {resp.status_code}")
                    else:
                        cl_header = resp.headers.get("content-length")
                        if cl_header:
                            try:
                                content_len = int(cl_header)
                            except ValueError:
                                content_len = -1
                            if content_len > self._max_response_bytes:
                                raise ResponseTooLargeError(url, self._max_response_bytes, content_len)

                        buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            if len(buf) + len(chunk) > self._max_response_bytes:
                                received = len(buf) + len(chunk)
                                buf.clear()
                                raise ResponseTooLargeError(url, self._max_response_bytes, received)
                            buf.extend(chunk)
                        try:
                            parsed = json.loads(buf)
                        except (ValueError, UnicodeDecodeError) as exc:
                            raise ATSClientError(url, resp.status_code, f"Invalid JSON: {exc}") from exc
                        finally:
                            buf.clear()
                            del buf
                        return resp.status_code, parsed
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = str(exc)
                if attempt >= self._max_retries:
                    raise ATSClientError(url, last_status, f"Transport failure: {exc}") from exc
                retry_delay = self._backoff_base_seconds * (2**attempt)

            if retry_delay is not None:
                await asyncio.sleep(retry_delay)

        raise ATSClientError(url, last_status, last_error or "Exhausted retries")

    async def _request_with_guard(self, ats: str, region: str, url: str) -> tuple[int, Any]:
        if ats == "greenhouse":
            async with self._gh_sem:
                return await self._stream_json(url)
        if ats == "ashby":
            async with self._ashby_sem:
                return await self._stream_json(url)
        host = lever_host_for_region(region)
        lock = self._lever_locks[host]
        async with lock:
            now = time.monotonic()
            elapsed = now - self._lever_last_call[host]
            remaining = self._lever_delay_seconds - elapsed
            if self._lever_last_call[host] > 0.0 and remaining > 0.0:
                await asyncio.sleep(remaining)
            try:
                return await self._stream_json(url)
            finally:
                self._lever_last_call[host] = time.monotonic()

    async def fetch_board(
        self,
        ats: str,
        slug: str,
        *,
        region: str = "us",
        include_content: bool = True,
        include_compensation: bool = True,
    ) -> tuple[int, Any]:
        """Fetch all postings for a validated ATS board."""
        ats_v = validate_ats(ats)
        region_v = validate_region(region) if ats_v == "lever" else "us"
        url = build_board_url(
            ats_v,
            slug,
            region=region_v,
            include_content=include_content,
            include_compensation=include_compensation,
        )
        return await self._request_with_guard(ats_v, region_v, url)

    async def fetch_single_job(
        self,
        ats: str,
        slug: str,
        job_id: str,
        *,
        region: str = "us",
    ) -> tuple[int, dict[str, Any] | None]:
        """Fetch a single job posting (Greenhouse or Lever only)."""
        ats_v = validate_ats(ats)
        region_v = validate_region(region) if ats_v == "lever" else "us"
        url = build_single_job_url(ats_v, slug, job_id, region=region_v)
        status, payload = await self._request_with_guard(ats_v, region_v, url)
        if status in (404, 410) or payload is None:
            return status, None
        if not isinstance(payload, dict):
            raise ATSClientError(url, status, f"Expected JSON object, got {type(payload).__name__}")
        return status, payload
