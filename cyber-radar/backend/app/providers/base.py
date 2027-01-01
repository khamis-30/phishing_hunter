"""What every provider integration shares: HTTP access, limits, retries, errors and dataset definitions."""

import random
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import httpx

from .. import __version__
from ..cache import wait_for_slot
from ..records import Batch

MAX_BODY = 64 * 1024 * 1024
RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}


class ProviderError(Exception):
    """A failure with a message that is safe to show. Never contains keys, headers or bodies."""

    def __init__(self, kind: str, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after


@dataclass(frozen=True)
class Limit:
    requests: int
    seconds: int
    name: str = "default"


@lru_cache
def connections() -> httpx.Client:
    """One connection pool per process, so a run of many requests reuses its connections."""
    return httpx.Client(
        headers={"User-Agent": f"GlobalCyberThreatRadar/{__version__}"}, follow_redirects=False
    )


@dataclass
class ProviderClient:
    """HTTP client for fixed provider hosts. It cannot be pointed at any other address."""

    provider_id: str
    base_url: str
    headers: dict[str, str] = field(default_factory=dict)
    limits: tuple[Limit, ...] = (Limit(60, 60),)
    timeout: float = 30.0
    attempts: int = 3
    max_wait: float = 120.0

    def get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")
        last: ProviderError | None = None
        for attempt in range(self.attempts):
            for limit in self.limits:
                if not wait_for_slot(
                    f"{self.provider_id}:{limit.name}", limit.requests, limit.seconds, self.max_wait
                ):
                    raise ProviderError("rate_limited", "Local request budget for this provider is used up")
            try:
                with connections().stream(
                    "GET",
                    url,
                    params=params,
                    headers=self.headers,
                    timeout=httpx.Timeout(self.timeout, connect=10),
                ) as response:
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body += chunk
                        if len(body) > MAX_BODY:
                            raise ProviderError("invalid_response", "Response is larger than allowed")
                result = httpx.Response(
                    response.status_code, headers=response.headers, request=response.request
                )
                result._content = bytes(body)
            except httpx.TimeoutException:
                last = ProviderError("timeout", f"No answer within {self.timeout:.0f} seconds")
            except httpx.HTTPError as exc:
                last = ProviderError("unavailable", f"Connection failed ({type(exc).__name__})")
            else:
                if result.status_code == 200:
                    return result
                last = self._status_error(result)
                if result.status_code not in RETRY_STATUS:
                    raise last
                if last.retry_after and last.retry_after > 60:
                    raise last
            if attempt + 1 < self.attempts:
                time.sleep((last.retry_after if last else None) or 2**attempt + random.random())  # noqa: S311
        raise last or ProviderError("unavailable", "Request failed")

    @staticmethod
    def _status_error(response: httpx.Response) -> ProviderError:
        code = response.status_code
        if code in (401, 403):
            return ProviderError(
                "auth", f"Access refused (HTTP {code}). Check the credential and its permissions"
            )
        if code == 429:
            after = response.headers.get("retry-after", "")
            return ProviderError(
                "rate_limited", "Provider rate limit reached", int(after) if after.isdigit() else None
            )
        if 300 <= code < 400:
            return ProviderError("invalid_response", f"Unexpected redirect (HTTP {code})")
        return ProviderError("unavailable", f"Provider answered HTTP {code}")

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self.get(path, params)
        try:
            return response.json()
        except ValueError:
            raise ProviderError("invalid_response", "Response is not valid JSON") from None


Collector = Callable[[], Iterator[Batch]]


@dataclass(frozen=True)
class Dataset:
    id: str
    label: str
    interval_seconds: int
    timeliness: str  # live | near_real_time | periodic
    collect: Collector | None  # None: fed by the streaming service


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    name: str
    description: str
    homepage: str
    attribution: str
    limitations: str
    datasets: tuple[Dataset, ...]
    enabled: Callable[[], bool]
    configured: Callable[[], bool] = lambda: True
    credential_env: str | None = None


def expect(payload: Any, *path: str) -> Any:
    """Read a required field, or fail as an invalid response instead of a KeyError."""
    for key in path:
        if not isinstance(payload, dict) or key not in payload:
            raise ProviderError("invalid_response", f"Response has no field '{'.'.join(path)}'")
        payload = payload[key]
    return payload
