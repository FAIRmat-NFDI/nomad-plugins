from __future__ import annotations

import asyncio
import math
from enum import Enum
from typing import Any
from urllib.parse import quote

import httpx

from nomad_plugins.pyproject import parse_requirement_name
from nomad_plugins.transform import normalize_dependency_name

DEFAULT_REQUEST_RETRIES = 2
DEFAULT_REQUEST_TIMEOUT = 30.0
DEFAULT_RETRY_BACKOFF = 0.25
MAX_RETRY_DELAY = 30.0
DEFAULT_PYPI_CONCURRENCY = 10
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


class OasisURLs(Enum):
    CENTRAL = (
        'https://gitlab.mpcdf.mpg.de/nomad-lab/nomad-distro/-/raw/main/requirements.txt'
    )
    EXAMPLE = (
        'https://gitlab.mpcdf.mpg.de/nomad-lab/nomad-distro/-/raw/'
        'test-oasis/requirements.txt'
    )


class EnrichmentClient:
    def __init__(  # noqa: PLR0913
        self,
        *,
        client: httpx.AsyncClient | None = None,
        request_retries: int = DEFAULT_REQUEST_RETRIES,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        retry_backoff: float = DEFAULT_RETRY_BACKOFF,
        pypi_concurrency: int = DEFAULT_PYPI_CONCURRENCY,
    ) -> None:
        if pypi_concurrency < 1:
            raise ValueError('pypi_concurrency must be at least 1.')
        self.request_retries = request_retries
        self.request_timeout = request_timeout
        self.retry_backoff = retry_backoff
        self.pypi_concurrency = pypi_concurrency
        self._client = client
        self._owns_client = client is None
        self._pypi_semaphore = asyncio.Semaphore(pypi_concurrency)
        self._pypi_lookup_tasks: dict[str, asyncio.Task[bool]] = {}

    async def __aenter__(self) -> EnrichmentClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                headers={'User-Agent': 'nomad-plugin-catalogue'},
                timeout=self.request_timeout,
            )
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _request(
        self,
        method: str,
        url: str,
        *,
        semaphore: asyncio.Semaphore | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        if self._client is None:
            raise RuntimeError(
                'EnrichmentClient must be used as an async context manager.'
            )

        request_headers = {'User-Agent': 'nomad-plugin-catalogue'}
        if headers := kwargs.pop('headers', None):
            request_headers.update(headers)

        for attempt in range(self.request_retries + 1):
            try:
                if semaphore is None:
                    response = await self._client.request(
                        method,
                        url,
                        headers=request_headers,
                        timeout=self.request_timeout,
                        **kwargs,
                    )
                else:
                    async with semaphore:
                        response = await self._client.request(
                            method,
                            url,
                            headers=request_headers,
                            timeout=self.request_timeout,
                            **kwargs,
                        )
            except (httpx.TimeoutException, httpx.TransportError):
                if attempt >= self.request_retries:
                    raise
                await asyncio.sleep(self._backoff_delay(attempt))
                continue

            if (
                response.status_code in RETRYABLE_STATUS_CODES
                and attempt < self.request_retries
            ):
                await asyncio.sleep(self._retry_delay(attempt, response))
                continue

            response.raise_for_status()
            return response

        raise AssertionError('Enrichment request retry loop ended unexpectedly.')

    async def fetch_page(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response | None:
        """Fetch a non-GitHub page used by the current enrichment logic."""
        try:
            return await self._request('GET', url, headers=headers, params=params)
        except (httpx.HTTPStatusError, httpx.RequestError):
            return None

    async def fetch_nomad_deployment_requirements(
        self,
        requirements_url: str,
    ) -> set[str]:
        """Fetch package names from a NOMAD deployment requirements file."""
        response = await self.fetch_page(requirements_url)
        if response is None:
            return set()
        return {
            dependency_name
            for line in response.text.splitlines()[2:]
            if line.strip() and not line.lstrip().startswith('#')
            if (dependency_name := parse_requirement_name(line)) is not None
        }

    async def package_exists_on_pypi(self, package_name: str) -> bool:
        """Return whether PyPI currently has a project with this name."""
        if self._client is None:
            raise RuntimeError(
                'EnrichmentClient must be used as an async context manager.'
            )
        normalized_name = normalize_dependency_name(package_name)
        if not normalized_name:
            return False

        task = self._pypi_lookup_tasks.get(normalized_name)
        if task is None:
            task = asyncio.create_task(self._check_package_exists_on_pypi(package_name))
            self._pypi_lookup_tasks[normalized_name] = task
        return await task

    async def _check_package_exists_on_pypi(self, package_name: str) -> bool:
        quoted_name = quote(package_name, safe='')
        url = f'https://pypi.org/pypi/{quoted_name}/json'
        try:
            response = await self._request('HEAD', url, semaphore=self._pypi_semaphore)
        except (httpx.HTTPStatusError, httpx.RequestError):
            return False
        return response.is_success

    def _retry_delay(self, attempt: int, response: httpx.Response) -> float:
        retry_after = self._parse_retry_after(response.headers.get('Retry-After'))
        if retry_after is not None:
            return min(retry_after, MAX_RETRY_DELAY)
        return self._backoff_delay(attempt)

    def _backoff_delay(self, attempt: int) -> float:
        return min(self.retry_backoff * (2**attempt), MAX_RETRY_DELAY)

    @staticmethod
    def _parse_retry_after(value: str | None) -> float | None:
        if value is None:
            return None
        try:
            parsed = float(value)
        except ValueError:
            return None
        if not math.isfinite(parsed) or parsed < 0:
            return None
        return parsed


async def fetch_nomad_deployment_requirements(
    requirements_url: str,
    *,
    enrichment_client: EnrichmentClient | None = None,
) -> set[str]:
    """Fetch package names from a NOMAD deployment requirements file."""
    if enrichment_client is not None:
        return await enrichment_client.fetch_nomad_deployment_requirements(
            requirements_url
        )
    async with EnrichmentClient() as client:
        return await client.fetch_nomad_deployment_requirements(requirements_url)


async def package_exists_on_pypi(
    package_name: str,
    *,
    enrichment_client: EnrichmentClient | None = None,
) -> bool:
    """Return whether PyPI currently has a project with this name."""
    if enrichment_client is not None:
        return await enrichment_client.package_exists_on_pypi(package_name)
    async with EnrichmentClient() as client:
        return await client.package_exists_on_pypi(package_name)


async def fetch_page_async(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    enrichment_client: EnrichmentClient | None = None,
) -> httpx.Response | None:
    """Fetch a non-GitHub page used by the current enrichment logic."""
    if enrichment_client is not None:
        return await enrichment_client.fetch_page(url, headers=headers, params=params)
    async with EnrichmentClient() as client:
        return await client.fetch_page(url, headers=headers, params=params)
