import asyncio
import math
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from nomad_plugins.github import (
    GITHUB_CODE_SEARCH_LIMIT,
    MAX_RATE_LIMIT_RETRY_DELAY,
    MAX_RETRY_DELAY,
    GitHubAuthenticationError,
    GitHubClient,
    GitHubError,
    GitHubSearchDiagnostics,
    GitHubSearchIncompleteError,
)


def _search_item(index: int) -> dict:
    return {
        'path': f'packages/plugin-{index}/pyproject.toml',
        'url': f'https://api.github.test/contents/{index}',
        'repository': {
            'full_name': f'example/plugin-{index}',
            'html_url': f'https://github.com/example/plugin-{index}',
        },
    }


def test_code_search_uses_max_page_size_without_obsolete_sorting():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params['per_page'] == '100'
        assert 'sort' not in request.url.params
        assert 'order' not in request.url.params
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 0,
                'incomplete_results': False,
                'items': [],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query')

    assert asyncio.run(run_search()).items == []


def test_code_search_pacing_applies_across_queries():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 0,
                'incomplete_results': False,
                'items': [],
            },
        )

    async def run_searches():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                await client.search_code('first', request_delay_seconds=6.5)
                await client.search_code('second', request_delay_seconds=6.5)

    with patch(
        'nomad_plugins.github.asyncio.sleep',
        new=AsyncMock(),
    ) as sleep:
        asyncio.run(run_searches())

    sleep.assert_awaited_once_with(6.5)


def test_code_search_paginates_and_reports_diagnostics():
    expected_count = 2
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        page = int(request.url.params['page'])
        items = [_search_item(page)]
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': expected_count,
                'incomplete_results': False,
                'items': items,
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query', per_page=1)

    result = asyncio.run(run_search())

    assert [item.path for item in result.items] == [
        'packages/plugin-1/pyproject.toml',
        'packages/plugin-2/pyproject.toml',
    ]
    assert result.diagnostics.total_count == expected_count
    assert result.diagnostics.fetched_count == expected_count
    assert result.diagnostics.page_count == expected_count
    assert result.diagnostics.incomplete_results is False
    assert result.diagnostics.result_limit_reached is False
    assert requests[0].headers['Authorization'] == 'Bearer secret'
    assert requests[0].headers['X-GitHub-Api-Version'] == '2022-11-28'


def test_code_search_follows_a_growing_live_result_count():
    final_count = 3

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params['page'])
        total_count = 2 if page == 1 else final_count
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': total_count,
                'incomplete_results': False,
                'items': [_search_item(page)],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query', per_page=1)

    result = asyncio.run(run_search())

    assert result.diagnostics.total_count == final_count
    assert result.diagnostics.fetched_count == final_count
    assert result.diagnostics.page_count == final_count


def test_code_search_rejects_an_early_empty_page():
    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params['page'])
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 2,
                'incomplete_results': False,
                'items': [_search_item(1)] if page == 1 else [],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query', per_page=1)

    with pytest.raises(GitHubSearchIncompleteError, match='fetched 1 of 2'):
        asyncio.run(run_search())


@pytest.mark.parametrize(
    ('total_count', 'incomplete_results', 'message'),
    [
        (1, True, 'incomplete_results=true'),
        (
            GITHUB_CODE_SEARCH_LIMIT + 1,
            False,
            'exceeds GitHub',
        ),
    ],
)
def test_code_search_rejects_incomplete_or_capped_results(
    total_count: int,
    incomplete_results: bool,
    message: str,
):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': total_count,
                'incomplete_results': incomplete_results,
                'items': [_search_item(1)],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query')

    with pytest.raises(GitHubSearchIncompleteError, match=message) as exc_info:
        asyncio.run(run_search())

    assert exc_info.value.diagnostics.total_count == total_count
    assert "query 'query'" in str(exc_info.value)


@pytest.mark.parametrize('status_code', [429, 503])
def test_transient_github_failure_retries_within_bound(status_code: int):
    expected_attempts = 2
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                status_code,
                request=request,
                json={'message': 'busy'},
            )
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 0,
                'incomplete_results': False,
                'items': [],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                request_retries=1,
                retry_backoff=0,
            ) as client:
                return await client.search_code('query')

    result = asyncio.run(run_search())

    assert result.items == []
    assert attempts == expected_attempts


def test_transport_failure_exhausts_bounded_retries():
    expected_attempts = 2
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise httpx.ReadTimeout('timed out', request=request)

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                request_retries=1,
                retry_backoff=0,
            ) as client:
                return await client.search_code('query')

    with pytest.raises(GitHubError, match='after 2 attempts'):
        asyncio.run(run_search())

    assert attempts == expected_attempts


def test_authentication_failure_is_actionable_and_not_retried():
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(401, request=request, json={'message': 'Bad credentials'})

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('invalid', client=http) as client:
                return await client.search_code('query')

    with pytest.raises(GitHubAuthenticationError, match='GITHUB_TOKEN'):
        asyncio.run(run_search())

    assert attempts == 1


def test_malformed_github_response_is_actionable():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={'items': []})

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query')

    with pytest.raises(GitHubError, match='invalid response'):
        asyncio.run(run_search())


def test_repository_status_and_fork_lineage_are_parsed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                'owner': {'login': 'example', 'type': 'Organization'},
                'archived': False,
                'fork': True,
                'stargazers_count': 5,
                'created_at': '2024-01-01T00:00:00Z',
                'pushed_at': '2024-01-02T00:00:00Z',
                'default_branch': 'main',
                'parent': {'html_url': 'https://github.com/upstream/parent'},
                'source': {'html_url': 'https://github.com/upstream/source'},
            },
        )

    async def fetch_repository():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.fetch_repository('example/plugin')

    repository = asyncio.run(fetch_repository())

    assert repository.owner.login == 'example'
    assert repository.owner.type == 'Organization'
    assert repository.default_branch == 'main'
    assert str(repository.parent.html_url) == 'https://github.com/upstream/parent'
    assert str(repository.source.html_url) == 'https://github.com/upstream/source'


def test_rate_limit_reset_within_window_sleeps_delta_and_retries():
    now = 1_700_000_000.0
    reset_delta = 12.5
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                403,
                request=request,
                headers={
                    'X-RateLimit-Remaining': '0',
                    'X-RateLimit-Reset': str(now + reset_delta),
                },
                json={'message': 'API rate limit exceeded'},
            )
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 0,
                'incomplete_results': False,
                'items': [],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                request_retries=1,
            ) as client:
                return await client.search_code('query')

    with (
        patch('nomad_plugins.github.time.time', return_value=now),
        patch('nomad_plugins.github.asyncio.sleep', new=AsyncMock()) as sleep,
    ):
        result = asyncio.run(run_search())

    assert result.items == []
    assert attempts == 2  # noqa: PLR2004
    sleep.assert_awaited_once_with(reset_delta)


def test_rate_limit_reset_beyond_window_fails_fast_without_sleeping():
    now = 1_700_000_000.0
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(
            403,
            request=request,
            headers={
                'X-RateLimit-Remaining': '0',
                'X-RateLimit-Reset': str(now + MAX_RATE_LIMIT_RETRY_DELAY + 30.0),
            },
            json={'message': 'API rate limit exceeded'},
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                request_retries=2,
            ) as client:
                return await client.search_code('query')

    with (
        patch('nomad_plugins.github.time.time', return_value=now),
        patch('nomad_plugins.github.asyncio.sleep', new=AsyncMock()) as sleep,
    ):
        with pytest.raises(
            GitHubError,
            match='HTTP 403.*rate limit reset exceeds',
        ):
            asyncio.run(run_search())

    assert attempts == 1
    sleep.assert_not_awaited()


@pytest.mark.parametrize(
    ('status_code', 'retry_after', 'expected_delay'),
    [
        (429, '4.5', 4.5),
        (429, '120', MAX_RATE_LIMIT_RETRY_DELAY),
        (503, '120', MAX_RETRY_DELAY),
        (429, 'not-a-number', 0.5),
        (429, '-5', 0.5),
        (429, 'nan', 0.5),
        (429, 'inf', 0.5),
    ],
)
def test_retry_after_header_handling(
    status_code: int,
    retry_after: str,
    expected_delay: float,
):
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                status_code,
                request=request,
                headers={'Retry-After': retry_after},
                json={'message': 'busy'},
            )
        return httpx.Response(
            200,
            request=request,
            json={
                'total_count': 0,
                'incomplete_results': False,
                'items': [],
            },
        )

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                request_retries=1,
                retry_backoff=0.5,
            ) as client:
                return await client.search_code('query')

    with patch('nomad_plugins.github.asyncio.sleep', new=AsyncMock()) as sleep:
        asyncio.run(run_search())

    assert attempts == 2  # noqa: PLR2004
    sleep.assert_awaited_once_with(expected_delay)


@pytest.mark.parametrize('delay', [math.nan, math.inf, -math.inf])
def test_search_code_rejects_non_finite_request_delay(delay: float):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={})

    async def run_search():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient('secret', client=http) as client:
                return await client.search_code('query', request_delay_seconds=delay)

    with pytest.raises(ValueError, match='finite non-negative'):
        asyncio.run(run_search())


def test_search_incomplete_error_formats_search_type_and_result_limit_dynamically():
    diagnostics = GitHubSearchDiagnostics(
        query='topic:nomad-plugin',
        total_count=150,
        fetched_count=100,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=True,
        search_type='repository',
        result_limit=120,
    )

    error = GitHubSearchIncompleteError(diagnostics)

    assert str(error) == (
        "GitHub repository search is incomplete for query 'topic:nomad-plugin': "
        "total_count exceeds GitHub's 120-result search window; "
        'fetched 100 of 150 reported results.'
    )


def test_github_client_enforces_max_concurrency():
    max_concurrency = 2
    in_flight = 0
    peak_in_flight = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak_in_flight
        in_flight += 1
        peak_in_flight = max(peak_in_flight, in_flight)
        try:
            await asyncio.sleep(0.02)
            if request.url.path.startswith('/repos/'):
                return httpx.Response(
                    200,
                    request=request,
                    json={
                        'owner': {'login': 'example', 'type': 'Organization'},
                        'archived': False,
                        'fork': False,
                        'stargazers_count': 1,
                    },
                )
            return httpx.Response(200, request=request, text='[project]\nname = "a"\n')
        finally:
            in_flight -= 1

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with GitHubClient(
                'secret',
                client=http,
                max_concurrency=max_concurrency,
            ) as client:
                await asyncio.gather(
                    *(client.fetch_repository(f'example/repo-{i}') for i in range(4)),
                    *(
                        client.fetch_text(f'https://api.github.test/contents/{i}')
                        for i in range(4)
                    ),
                )

    asyncio.run(run())

    assert peak_in_flight == max_concurrency


def test_github_client_rejects_invalid_max_concurrency():
    with pytest.raises(ValueError, match='max_concurrency'):
        GitHubClient('secret', max_concurrency=0)
