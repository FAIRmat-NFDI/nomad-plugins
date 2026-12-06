import asyncio
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from nomad_plugins.enrichment import (
    MAX_RETRY_DELAY,
    EnrichmentClient,
    fetch_nomad_deployment_requirements,
    fetch_page_async,
    package_exists_on_pypi,
)


def test_enrichment_client_reuses_single_http_client_across_calls():
    seen_requests: list[httpx.Request] = []
    created_clients: list[httpx.AsyncClient] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path.endswith('requirements.txt'):
            return httpx.Response(
                200,
                request=request,
                text='# header 1\n# header 2\nnomad-plugin-a==1.0.0\n',
            )
        if request.method == 'HEAD':
            return httpx.Response(200, request=request)
        return httpx.Response(200, request=request, text='ok')

    original_async_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        kwargs['transport'] = httpx.MockTransport(handler)
        client = original_async_client(*args, **kwargs)
        created_clients.append(client)
        return client

    async def run():
        with patch('nomad_plugins.enrichment.httpx.AsyncClient', new=client_factory):
            async with EnrichmentClient() as enrichment:
                page = await enrichment.fetch_page('https://example.test/info')
                reqs = await enrichment.fetch_nomad_deployment_requirements(
                    'https://example.test/requirements.txt'
                )
                exists = await enrichment.package_exists_on_pypi('nomad-plugin-a')
                return page, reqs, exists

    page, reqs, exists = asyncio.run(run())

    assert len(created_clients) == 1
    assert page is not None
    assert page.text == 'ok'
    assert reqs == {'nomad-plugin-a'}
    assert exists is True
    assert len(seen_requests) == 3  # noqa: PLR2004
    assert all(
        request.headers['User-Agent'] == 'nomad-plugin-catalogue'
        for request in seen_requests
    )


@pytest.mark.parametrize('status_code', [429, 503])
def test_enrichment_retries_retryable_status_and_respects_retry_after(status_code: int):
    expected_attempts = 2
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                status_code,
                request=request,
                headers={'Retry-After': '1.5'},
            )
        return httpx.Response(200, request=request, text='recovered')

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=1,
                retry_backoff=0.25,
            ) as enrichment:
                return await enrichment.fetch_page('https://example.test/page')

    with patch(
        'nomad_plugins.enrichment.asyncio.sleep',
        new=AsyncMock(),
    ) as sleep:
        response = asyncio.run(run())

    assert response is not None
    assert response.text == 'recovered'
    assert attempts == expected_attempts
    sleep.assert_awaited_once_with(1.5)


@pytest.mark.parametrize('retry_after', ['invalid', '-2', 'nan', 'inf'])
def test_enrichment_ignores_invalid_retry_after_and_uses_backoff(retry_after: str):
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                429,
                request=request,
                headers={'Retry-After': retry_after},
            )
        return httpx.Response(200, request=request, text='ok')

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=1,
                retry_backoff=0.5,
            ) as enrichment:
                return await enrichment.fetch_page('https://example.test/page')

    with patch(
        'nomad_plugins.enrichment.asyncio.sleep',
        new=AsyncMock(),
    ) as sleep:
        response = asyncio.run(run())

    assert response is not None
    sleep.assert_awaited_once_with(0.5)


def test_enrichment_caps_retry_after_at_max_retry_delay():
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                429,
                request=request,
                headers={'Retry-After': '999'},
            )
        return httpx.Response(200, request=request, text='ok')

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=1,
            ) as enrichment:
                return await enrichment.fetch_page('https://example.test/page')

    with patch(
        'nomad_plugins.enrichment.asyncio.sleep',
        new=AsyncMock(),
    ) as sleep:
        response = asyncio.run(run())

    assert response is not None
    sleep.assert_awaited_once_with(MAX_RETRY_DELAY)


def test_enrichment_retries_transport_error_and_recovers():
    expected_attempts = 2
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ReadTimeout('timed out', request=request)
        return httpx.Response(200, request=request, text='recovered')

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=1,
                retry_backoff=0.25,
            ) as enrichment:
                return await enrichment.fetch_page('https://example.test/page')

    with patch(
        'nomad_plugins.enrichment.asyncio.sleep',
        new=AsyncMock(),
    ) as sleep:
        response = asyncio.run(run())

    assert response is not None
    assert response.text == 'recovered'
    assert attempts == expected_attempts
    sleep.assert_awaited_once_with(0.25)


def test_pypi_lookup_handles_200_404_exhausted_503_and_quoting():
    seen_paths: list[str] = []
    attempts_503 = 0
    attempts_404 = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_503, attempts_404
        assert request.method == 'HEAD'
        seen_paths.append(request.url.raw_path.decode('ascii'))
        if request.url.raw_path == b'/pypi/present-pkg/json':
            return httpx.Response(200, request=request)
        if request.url.raw_path == b'/pypi/missing-pkg/json':
            attempts_404 += 1
            return httpx.Response(404, request=request)
        if request.url.raw_path == b'/pypi/flaky-pkg/json':
            attempts_503 += 1
            return httpx.Response(503, request=request)
        if request.url.raw_path == b'/pypi/my%2Fpkg%3Fx%3D1/json':
            return httpx.Response(200, request=request)
        return httpx.Response(404, request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=2,
                retry_backoff=0,
            ) as enrichment:
                present = await enrichment.package_exists_on_pypi('present-pkg')
                missing = await enrichment.package_exists_on_pypi('missing-pkg')
                flaky = await enrichment.package_exists_on_pypi('flaky-pkg')
                quoted = await enrichment.package_exists_on_pypi('my/pkg?x=1')
                return present, missing, flaky, quoted

    present, missing, flaky, quoted = asyncio.run(run())

    assert present is True
    assert missing is False
    assert flaky is False
    assert quoted is True
    assert attempts_404 == 1
    assert attempts_503 == 3  # noqa: PLR2004
    assert '/pypi/my%2Fpkg%3Fx%3D1/json' in seen_paths


def test_pypi_lookup_deduplicates_normalized_names():
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        await asyncio.sleep(0)
        return httpx.Response(200, request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(client=http) as enrichment:
                first, second = await asyncio.gather(
                    enrichment.package_exists_on_pypi('my_pkg'),
                    enrichment.package_exists_on_pypi('my-pkg'),
                )
                third = await enrichment.package_exists_on_pypi('My.Pkg')
                return first, second, third

    assert asyncio.run(run()) == (True, True, True)
    assert len(requests) == 1


def test_pypi_lookup_enforces_concurrency_bound():
    max_concurrency = 2
    in_flight = 0
    peak_in_flight = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak_in_flight
        in_flight += 1
        peak_in_flight = max(peak_in_flight, in_flight)
        try:
            await asyncio.sleep(0.02)
            return httpx.Response(200, request=request)
        finally:
            in_flight -= 1

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                pypi_concurrency=max_concurrency,
            ) as enrichment:
                return await asyncio.gather(
                    *(enrichment.package_exists_on_pypi(f'pkg-{i}') for i in range(6))
                )

    results = asyncio.run(run())

    assert results == [True] * 6
    assert peak_in_flight == max_concurrency


def test_enrichment_client_rejects_invalid_pypi_concurrency():
    with pytest.raises(ValueError, match='pypi_concurrency'):
        EnrichmentClient(pypi_concurrency=0)


def test_deployment_requirements_parsing_skips_headers_and_comments():
    requirements_body = '\n'.join(
        [
            '# Autogenerated header line 1',
            'ignored-line-2==0.1.0',
            '',
            '   # indented comment',
            'nomad-plugin-alpha==1.2.3',
            'nomad-plugin-beta[extra]>=2.0',
            '# another comment',
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, text=requirements_body)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(client=http) as enrichment:
                return await fetch_nomad_deployment_requirements(
                    'https://example.test/requirements.txt',
                    enrichment_client=enrichment,
                )

    assert asyncio.run(run()) == {'nomad-plugin-alpha', 'nomad-plugin-beta'}


def test_deployment_requirements_returns_empty_set_after_exhausted_errors():
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(
                client=http,
                request_retries=2,
                retry_backoff=0,
            ) as enrichment:
                return await enrichment.fetch_nomad_deployment_requirements(
                    'https://example.test/requirements.txt'
                )

    assert asyncio.run(run()) == set()
    assert attempts == 3  # noqa: PLR2004


def test_standalone_helpers_accept_injected_enrichment_client():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == 'HEAD':
            return httpx.Response(200, request=request)
        return httpx.Response(200, request=request, text='hello')

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(client=http) as enrichment:
                page = await fetch_page_async(
                    'https://example.test/page',
                    enrichment_client=enrichment,
                )
                exists = await package_exists_on_pypi(
                    'sample-pkg',
                    enrichment_client=enrichment,
                )
                return page, exists

    page, exists = asyncio.run(run())

    assert page is not None
    assert page.text == 'hello'
    assert exists is True
