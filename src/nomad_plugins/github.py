from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field, HttpUrl, ValidationError

GITHUB_API_BASE_URL = 'https://api.github.com'
GITHUB_API_VERSION = '2022-11-28'
GITHUB_CODE_SEARCH_LIMIT = 1000
DEFAULT_PER_PAGE = 100
DEFAULT_MAX_CONCURRENCY = 10
DEFAULT_REQUEST_RETRIES = 2
DEFAULT_REQUEST_TIMEOUT = 30.0
DEFAULT_RETRY_BACKOFF = 0.25
MAX_RETRY_DELAY = 30.0
MAX_RATE_LIMIT_RETRY_DELAY = 65.0
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


class GitHubError(RuntimeError):
    """Base error for actionable GitHub API failures."""


class GitHubAuthenticationError(GitHubError):
    """Raised when GitHub rejects the configured credentials."""


class GitHubSearchIncompleteError(GitHubError):
    """Raised when GitHub cannot provide a complete search result."""

    def __init__(self, diagnostics: GitHubSearchDiagnostics) -> None:
        self.diagnostics = diagnostics
        reasons = []
        if diagnostics.incomplete_results:
            reasons.append('GitHub reported incomplete_results=true')
        if diagnostics.result_limit_reached:
            reasons.append(
                f"total_count exceeds GitHub's {diagnostics.result_limit}-result "
                'search window'
            )
        if diagnostics.fetched_count < min(
            diagnostics.total_count,
            diagnostics.result_limit,
        ):
            reasons.append(
                f'fetched {diagnostics.fetched_count} of '
                f'{diagnostics.total_count} reported results'
            )
        reason = '; '.join(reasons) or 'search completeness could not be verified'
        super().__init__(
            f'GitHub {diagnostics.search_type} search is incomplete for query '
            f'{diagnostics.query!r}: {reason}.'
        )


class GitHubOwner(BaseModel):
    login: str
    type: str | None = None


class GitHubRepositorySummary(BaseModel):
    full_name: str
    html_url: HttpUrl


class GitHubSearchResultItem(BaseModel):
    path: str
    url: HttpUrl
    repository: GitHubRepositorySummary


class GitHubCodeSearchPage(BaseModel):
    total_count: int = Field(ge=0)
    incomplete_results: bool
    items: list[GitHubSearchResultItem]


class GitHubRepositoryLink(BaseModel):
    html_url: HttpUrl


class GitHubRepositoryDetails(BaseModel):
    owner: GitHubOwner
    archived: bool
    fork: bool
    stargazers_count: int
    created_at: datetime | None = None
    pushed_at: datetime | None = None
    default_branch: str | None = None
    parent: GitHubRepositoryLink | None = None
    source: GitHubRepositoryLink | None = None


@dataclass(frozen=True)
class GitHubSearchDiagnostics:
    query: str
    total_count: int
    fetched_count: int
    page_count: int
    incomplete_results: bool
    result_limit_reached: bool
    search_type: Literal['code', 'repository'] = 'code'
    result_limit: int = GITHUB_CODE_SEARCH_LIMIT


@dataclass(frozen=True)
class GitHubSearchResult:
    items: list[GitHubSearchResultItem]
    diagnostics: GitHubSearchDiagnostics


class GitHubClient:
    def __init__(  # noqa: PLR0913
        self,
        token: str,
        *,
        client: httpx.AsyncClient | None = None,
        request_retries: int = DEFAULT_REQUEST_RETRIES,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        retry_backoff: float = DEFAULT_RETRY_BACKOFF,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        base_url: str = GITHUB_API_BASE_URL,
    ) -> None:
        if not token.strip():
            raise ValueError('A non-empty GitHub token is required.')
        if max_concurrency < 1:
            raise ValueError('GitHub max_concurrency must be at least 1.')
        self.token = token
        self.request_retries = request_retries
        self.request_timeout = request_timeout
        self.retry_backoff = retry_backoff
        self.max_concurrency = max_concurrency
        self.base_url = base_url.rstrip('/')
        self._client = client
        self._owns_client = client is None
        self._request_semaphore = asyncio.Semaphore(max_concurrency)
        self._code_search_request_made = False

    async def __aenter__(self) -> GitHubClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.request_timeout)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def search_code(
        self,
        query: str,
        *,
        per_page: int = DEFAULT_PER_PAGE,
        request_delay_seconds: float = 0,
    ) -> GitHubSearchResult:
        if per_page < 1 or per_page > 100:  # noqa: PLR2004
            raise ValueError('GitHub search per_page must be between 1 and 100.')
        if not math.isfinite(request_delay_seconds) or request_delay_seconds < 0:
            raise ValueError(
                'GitHub search request delay must be a finite non-negative number.'
            )

        items: list[GitHubSearchResultItem] = []
        total_count = 0
        page_count = 0
        incomplete_results = False
        result_limit_reached = False
        expected_count = 0
        exhausted_early = False

        while page_count == 0 or len(items) < expected_count:
            page_count += 1
            await self._pace_code_search(request_delay_seconds)
            response = await self._request(
                'GET',
                f'{self.base_url}/search/code',
                params={
                    'q': query,
                    'per_page': per_page,
                    'page': page_count,
                },
            )
            page = self._validate_response(GitHubCodeSearchPage, response)

            total_count = page.total_count
            result_limit_reached = (
                result_limit_reached or total_count > GITHUB_CODE_SEARCH_LIMIT
            )
            expected_count = min(total_count, GITHUB_CODE_SEARCH_LIMIT)

            incomplete_results = incomplete_results or page.incomplete_results
            items.extend(page.items)

            if not page.items and len(items) < expected_count:
                exhausted_early = True

            if page.incomplete_results or result_limit_reached or not page.items:
                break

            expected_pages = math.ceil(expected_count / per_page)
            if page_count >= expected_pages:
                break

        diagnostics = GitHubSearchDiagnostics(
            query=query,
            total_count=total_count,
            fetched_count=len(items),
            page_count=page_count,
            incomplete_results=incomplete_results,
            result_limit_reached=result_limit_reached,
        )
        if incomplete_results or result_limit_reached or exhausted_early:
            raise GitHubSearchIncompleteError(diagnostics)

        return GitHubSearchResult(items=items, diagnostics=diagnostics)

    async def _pace_code_search(self, request_delay_seconds: float) -> None:
        if self._code_search_request_made and request_delay_seconds:
            await asyncio.sleep(request_delay_seconds)
        self._code_search_request_made = True

    async def fetch_text(self, url: str) -> str:
        response = await self._request(
            'GET',
            url,
            headers={'Accept': 'application/vnd.github.raw'},
        )
        return response.text

    async def fetch_repository(
        self,
        repository_full_name: str,
    ) -> GitHubRepositoryDetails:
        response = await self._request(
            'GET',
            f'{self.base_url}/repos/{repository_full_name}',
        )
        return self._validate_response(GitHubRepositoryDetails, response)

    async def _request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        if self._client is None:
            raise RuntimeError('GitHubClient must be used as an async context manager.')

        request_headers = {
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {self.token}',
            'User-Agent': 'nomad-plugin-catalogue',
            'X-GitHub-Api-Version': GITHUB_API_VERSION,
        }
        request_headers.update(kwargs.pop('headers', {}))

        for attempt in range(self.request_retries + 1):
            try:
                async with self._request_semaphore:
                    response = await self._client.request(
                        method,
                        url,
                        headers=request_headers,
                        timeout=self.request_timeout,
                        **kwargs,
                    )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                if attempt >= self.request_retries:
                    raise GitHubError(
                        f'GitHub API request failed after '
                        f'{self.request_retries + 1} attempts: {exc}'
                    ) from exc
                await asyncio.sleep(self._backoff_delay(attempt))
                continue

            if response.status_code == httpx.codes.UNAUTHORIZED:
                raise GitHubAuthenticationError(
                    'GitHub API authentication failed. Check GITHUB_TOKEN.'
                )

            if response.is_success:
                return response

            if self._is_retryable(response) and attempt < self.request_retries:
                retry_delay = self._compute_retry_delay(attempt, response)
                if retry_delay is None:
                    detail = self._response_error_detail(response)
                    raise GitHubError(
                        f'GitHub API request failed with HTTP {response.status_code}'
                        f'{detail}: rate limit reset exceeds the '
                        f'{MAX_RATE_LIMIT_RETRY_DELAY:g}s retry window: '
                        f'{method} {url}'
                    )
                await asyncio.sleep(retry_delay)
                continue

            detail = self._response_error_detail(response)
            raise GitHubError(
                f'GitHub API request failed with HTTP {response.status_code}'
                f'{detail}: {method} {url}'
            )

        raise AssertionError('GitHub request retry loop ended unexpectedly.')

    def _is_retryable(self, response: httpx.Response) -> bool:
        if response.status_code in RETRYABLE_STATUS_CODES:
            return True
        return response.status_code == httpx.codes.FORBIDDEN and (
            response.headers.get('X-RateLimit-Remaining') == '0'
            or 'Retry-After' in response.headers
        )

    def _compute_retry_delay(
        self,
        attempt: int,
        response: httpx.Response,
    ) -> float | None:
        retry_after = self._parse_retry_after(response.headers.get('Retry-After'))
        if retry_after is not None:
            max_delay = (
                MAX_RATE_LIMIT_RETRY_DELAY
                if response.status_code
                in {httpx.codes.FORBIDDEN, httpx.codes.TOO_MANY_REQUESTS}
                else MAX_RETRY_DELAY
            )
            return min(retry_after, max_delay)

        if (
            response.headers.get('X-RateLimit-Remaining') == '0'
            and 'X-RateLimit-Reset' in response.headers
        ):
            reset_ts = self._parse_finite_float(
                response.headers.get('X-RateLimit-Reset')
            )
            if reset_ts is not None:
                reset_delay = max(0.0, reset_ts - time.time())
                if reset_delay > MAX_RATE_LIMIT_RETRY_DELAY:
                    return None
                return reset_delay

        return self._backoff_delay(attempt)

    def _backoff_delay(self, attempt: int) -> float:
        return min(self.retry_backoff * (2**attempt), MAX_RETRY_DELAY)

    @staticmethod
    def _parse_finite_float(value: str | None) -> float | None:
        if value is None:
            return None
        try:
            parsed = float(value)
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None

    @classmethod
    def _parse_retry_after(cls, value: str | None) -> float | None:
        parsed = cls._parse_finite_float(value)
        if parsed is None or parsed < 0:
            return None
        return parsed

    @staticmethod
    def _validate_response(model: type[BaseModel], response: httpx.Response) -> Any:
        try:
            return model.model_validate(response.json())
        except (ValueError, ValidationError) as exc:
            raise GitHubError(
                f'GitHub API returned an invalid response for {response.request.url}: '
                f'{exc}'
            ) from exc

    @staticmethod
    def _response_error_detail(response: httpx.Response) -> str:
        try:
            data = response.json()
        except ValueError:
            data = None
        message = data.get('message') if isinstance(data, dict) else None
        return f' ({message})' if isinstance(message, str) and message else ''
