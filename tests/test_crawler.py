import asyncio
import logging
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, call, patch

import httpx
import pytest

from nomad_plugins.config import (
    PRIMARY_CODE_SEARCH_QUERY,
    CatalogueConfig,
    GitHubDiscoveryConfig,
)
from nomad_plugins.crawler import find_plugins, get_toml_project
from nomad_plugins.discovery import discover_code_search_candidates
from nomad_plugins.enrichment import EnrichmentClient, OasisURLs
from nomad_plugins.github import (
    GitHubError,
    GitHubOwner,
    GitHubRepositoryDetails,
    GitHubRepositorySummary,
    GitHubSearchDiagnostics,
    GitHubSearchResult,
    GitHubSearchResultItem,
)
from nomad_plugins.models import DeploymentInfo, Plugin, RepositoryStatus


def test_find_plugins_deduplicates_queries_and_keeps_nested_projects():
    expected_candidate_count = 2
    plugins = [
        _plugin('github.com/example/monorepo#packages/parser'),
        _plugin('github.com/example/monorepo#packages/schema'),
    ]
    repository = GitHubRepositorySummary(
        full_name='example/monorepo',
        html_url='https://github.com/example/monorepo',
    )
    parser_item = GitHubSearchResultItem(
        path='packages/parser/pyproject.toml',
        url='https://api.github.test/contents/parser-primary',
        repository=repository,
    )
    duplicate_parser_item = parser_item.model_copy(
        update={'url': 'https://api.github.test/contents/parser-secondary'}
    )
    schema_item = GitHubSearchResultItem(
        path='packages/schema/pyproject.toml',
        url='https://api.github.test/contents/schema',
        repository=repository,
    )
    secondary_query = 'nomad-lab in:file filename:pyproject.toml'
    primary_diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=1,
        fetched_count=1,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    secondary_diagnostics = GitHubSearchDiagnostics(
        query=secondary_query,
        total_count=2,
        fetched_count=2,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    github_client = SimpleNamespace(
        search_code=AsyncMock(
            side_effect=[
                GitHubSearchResult(
                    items=[parser_item],
                    diagnostics=primary_diagnostics,
                ),
                GitHubSearchResult(
                    items=[duplicate_parser_item, schema_item],
                    diagnostics=secondary_diagnostics,
                ),
            ]
        ),
        fetch_repository=AsyncMock(return_value=SimpleNamespace()),
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY, secondary_query],
            code_search_request_delay_seconds=1,
        )
    )

    progress_updates: list[tuple[int, int]] = []
    with (
        patch(
            'nomad_plugins.crawler.fetch_nomad_deployment_requirements',
            new=AsyncMock(return_value=set()),
        ),
        patch(
            'nomad_plugins.crawler.get_plugin',
            new=AsyncMock(side_effect=plugins),
        ) as get_plugin,
    ):
        result = asyncio.run(
            find_plugins(
                'github-token',
                config=config,
                github_client=github_client,
                on_progress=lambda completed, total: progress_updates.append(
                    (completed, total)
                ),
            )
        )

    assert progress_updates == [(1, 2), (2, 2)]

    assert github_client.search_code.await_args_list == [
        call(PRIMARY_CODE_SEARCH_QUERY, request_delay_seconds=1.0),
        call(secondary_query, request_delay_seconds=1.0),
    ]
    github_client.fetch_repository.assert_awaited_once_with('example/monorepo')
    assert {
        str(awaited.kwargs['item'].url) for awaited in get_plugin.await_args_list
    } == {
        'https://api.github.test/contents/parser-primary',
        'https://api.github.test/contents/schema',
    }
    assert result.search_diagnostics == [
        primary_diagnostics,
        secondary_diagnostics,
    ]
    assert result.unique_candidate_count == expected_candidate_count
    assert {plugin.id for plugin in result.plugins} == {
        'github.com/example/monorepo#packages/parser',
        'github.com/example/monorepo#packages/schema',
    }


def test_code_search_failure_identifies_active_query_and_preserves_cause():
    secondary_query = 'nomad-lab in:file filename:pyproject.toml'
    primary_diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=0,
        fetched_count=0,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    original_error = GitHubError('GitHub API request failed with HTTP 503')
    github_client = SimpleNamespace(
        search_code=AsyncMock(
            side_effect=[
                GitHubSearchResult(items=[], diagnostics=primary_diagnostics),
                original_error,
            ]
        )
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY, secondary_query],
            code_search_request_delay_seconds=1,
        )
    )

    with pytest.raises(GitHubError) as exc_info:
        asyncio.run(discover_code_search_candidates(github_client, config))

    assert f'query {secondary_query!r}' in str(exc_info.value)
    assert exc_info.value.__cause__ is original_error
    assert github_client.search_code.await_args_list == [
        call(PRIMARY_CODE_SEARCH_QUERY, request_delay_seconds=1.0),
        call(secondary_query, request_delay_seconds=1.0),
    ]


def test_importing_catalogue_and_crawler_has_no_dotenv_or_inverted_dependency(
    tmp_path,
):
    (tmp_path / '.env').write_text(
        'NOMAD_PLUGINS_IMPORT_TEST_SENTINEL=loaded\n',
        encoding='utf-8',
    )
    script = """
import os
import sys
import dotenv

called = False
original_load_dotenv = dotenv.load_dotenv


def tracked_load_dotenv(*args, **kwargs):
    global called
    called = True
    return original_load_dotenv(*args, **kwargs)


dotenv.load_dotenv = tracked_load_dotenv

import nomad_plugins.catalogue

assert 'nomad_plugins.crawler' not in sys.modules
assert not called
assert 'NOMAD_PLUGINS_IMPORT_TEST_SENTINEL' not in os.environ

import nomad_plugins.crawler

assert not hasattr(nomad_plugins.crawler, 'click')
assert not called
assert 'NOMAD_PLUGINS_IMPORT_TEST_SENTINEL' not in os.environ
"""
    completed = subprocess.run(
        [sys.executable, '-c', script],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr


def test_find_plugins_does_not_call_on_progress_when_no_candidates():
    diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=0,
        fetched_count=0,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    github_client = SimpleNamespace(
        search_code=AsyncMock(
            return_value=GitHubSearchResult(items=[], diagnostics=diagnostics)
        ),
        fetch_repository=AsyncMock(),
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY],
            code_search_request_delay_seconds=0,
        )
    )
    progress_updates: list[tuple[int, int]] = []

    with patch(
        'nomad_plugins.crawler.fetch_nomad_deployment_requirements',
        new=AsyncMock(return_value=set()),
    ):
        result = asyncio.run(
            find_plugins(
                'github-token',
                config=config,
                github_client=github_client,
                on_progress=lambda completed, total: progress_updates.append(
                    (completed, total)
                ),
            )
        )

    assert result.plugins == []
    assert progress_updates == []


def test_get_toml_project_logs_warning_on_parse_error(caplog):
    search_result = GitHubSearchResultItem(
        path='pyproject.toml',
        url='https://api.github.test/contents/pyproject.toml',
        repository=GitHubRepositorySummary(
            full_name='example/broken',
            html_url='https://github.com/example/broken',
        ),
    )
    github_client = SimpleNamespace(
        fetch_text=AsyncMock(return_value='[tool.poetry]\nname = "broken"\n')
    )

    with caplog.at_level(logging.WARNING, logger='nomad_plugins.crawler'):
        project = asyncio.run(get_toml_project(search_result, github_client))

    assert project is None
    assert 'Failed to parse pyproject.toml from' in caplog.text
    assert 'https://api.github.test/contents/pyproject.toml' in caplog.text


def test_find_plugins_enforces_max_concurrency_for_repo_and_plugin_fetches():
    max_concurrency = 2
    repo_in_flight = 0
    peak_repo_in_flight = 0
    plugin_in_flight = 0
    peak_plugin_in_flight = 0

    items = [
        GitHubSearchResultItem(
            path='pyproject.toml',
            url=f'https://api.github.test/contents/{index}',
            repository=GitHubRepositorySummary(
                full_name=f'example/repo-{index}',
                html_url=f'https://github.com/example/repo-{index}',
            ),
        )
        for index in range(6)
    ]
    diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=len(items),
        fetched_count=len(items),
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )

    async def fake_fetch_repository(name: str):
        nonlocal repo_in_flight, peak_repo_in_flight
        repo_in_flight += 1
        peak_repo_in_flight = max(peak_repo_in_flight, repo_in_flight)
        try:
            await asyncio.sleep(0.02)
            return SimpleNamespace(name=name)
        finally:
            repo_in_flight -= 1

    async def fake_get_plugin(**kwargs):
        nonlocal plugin_in_flight, peak_plugin_in_flight
        plugin_in_flight += 1
        peak_plugin_in_flight = max(peak_plugin_in_flight, plugin_in_flight)
        try:
            await asyncio.sleep(0.02)
            full_name = kwargs['item'].repository.full_name
            return _plugin(f'github.com/{full_name}')
        finally:
            plugin_in_flight -= 1

    github_client = SimpleNamespace(
        search_code=AsyncMock(
            return_value=GitHubSearchResult(items=items, diagnostics=diagnostics)
        ),
        fetch_repository=fake_fetch_repository,
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY],
            code_search_request_delay_seconds=0,
        )
    )

    with (
        patch(
            'nomad_plugins.crawler.fetch_nomad_deployment_requirements',
            new=AsyncMock(return_value=set()),
        ),
        patch('nomad_plugins.crawler.get_plugin', new=fake_get_plugin),
    ):
        result = asyncio.run(
            find_plugins(
                'github-token',
                config=config,
                github_client=github_client,
                max_concurrency=max_concurrency,
            )
        )

    assert len(result.plugins) == len(items)
    assert peak_repo_in_flight == max_concurrency
    assert peak_plugin_in_flight == max_concurrency


def test_find_plugins_rejects_invalid_max_concurrency():
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY],
            code_search_request_delay_seconds=0,
        )
    )
    with pytest.raises(ValueError, match='max_concurrency'):
        asyncio.run(find_plugins('github-token', config=config, max_concurrency=0))


def test_find_plugins_shares_one_enrichment_client_across_deployment_and_pypi():
    items = [
        GitHubSearchResultItem(
            path='packages/a/pyproject.toml',
            url='https://api.github.test/contents/a',
            repository=GitHubRepositorySummary(
                full_name='example/monorepo',
                html_url='https://github.com/example/monorepo',
            ),
        ),
        GitHubSearchResultItem(
            path='packages/b/pyproject.toml',
            url='https://api.github.test/contents/b',
            repository=GitHubRepositorySummary(
                full_name='example/monorepo',
                html_url='https://github.com/example/monorepo',
            ),
        ),
    ]
    diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=2,
        fetched_count=2,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    repository = GitHubRepositoryDetails(
        owner=GitHubOwner(login='example', type='Organization'),
        archived=False,
        fork=False,
        stargazers_count=3,
    )
    github_client = SimpleNamespace(
        search_code=AsyncMock(
            return_value=GitHubSearchResult(items=items, diagnostics=diagnostics)
        ),
        fetch_repository=AsyncMock(return_value=repository),
        fetch_text=AsyncMock(
            side_effect=[
                '[project]\nname = "shared_plugin"\ndescription = "A"\n',
                '[project]\nname = "shared-plugin"\ndescription = "B"\n',
            ]
        ),
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY],
            code_search_request_delay_seconds=0,
        )
    )

    seen_requests: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url)))
        if str(request.url) == OasisURLs.CENTRAL.value:
            return httpx.Response(
                200,
                request=request,
                text='# header 1\n# header 2\nshared_plugin==1.0\n',
            )
        if str(request.url) == OasisURLs.EXAMPLE.value:
            return httpx.Response(
                200,
                request=request,
                text='# header 1\n# header 2\n',
            )
        if request.method == 'HEAD':
            return httpx.Response(200, request=request)
        return httpx.Response(404, request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            async with EnrichmentClient(client=http) as enrichment_client:
                return await find_plugins(
                    'github-token',
                    config=config,
                    github_client=github_client,
                    enrichment_client=enrichment_client,
                )

    result = asyncio.run(run())

    assert len(result.plugins) == 2  # noqa: PLR2004
    assert all(plugin.pypi_url is not None for plugin in result.plugins)
    head_requests = [url for method, url in seen_requests if method == 'HEAD']
    assert len(head_requests) == 1
    get_requests = {url for method, url in seen_requests if method == 'GET'}
    assert get_requests == {OasisURLs.CENTRAL.value, OasisURLs.EXAMPLE.value}


def test_find_plugins_creates_shared_enrichment_client_when_not_injected():
    item = GitHubSearchResultItem(
        path='pyproject.toml',
        url='https://api.github.test/contents/1',
        repository=GitHubRepositorySummary(
            full_name='example/plugin',
            html_url='https://github.com/example/plugin',
        ),
    )
    diagnostics = GitHubSearchDiagnostics(
        query=PRIMARY_CODE_SEARCH_QUERY,
        total_count=1,
        fetched_count=1,
        page_count=1,
        incomplete_results=False,
        result_limit_reached=False,
    )
    github_client = SimpleNamespace(
        search_code=AsyncMock(
            return_value=GitHubSearchResult(items=[item], diagnostics=diagnostics)
        ),
        fetch_repository=AsyncMock(return_value=SimpleNamespace()),
    )
    config = CatalogueConfig(
        github=GitHubDiscoveryConfig(
            code_search_queries=[PRIMARY_CODE_SEARCH_QUERY],
            code_search_request_delay_seconds=0,
        )
    )

    with (
        patch(
            'nomad_plugins.crawler.fetch_nomad_deployment_requirements',
            new=AsyncMock(return_value=set()),
        ) as fetch_reqs,
        patch(
            'nomad_plugins.crawler.get_plugin',
            new=AsyncMock(return_value=_plugin('github.com/example/plugin')),
        ) as get_plugin_mock,
    ):
        asyncio.run(
            find_plugins(
                'github-token',
                config=config,
                github_client=github_client,
            )
        )

    req_clients = [
        awaited.kwargs['enrichment_client'] for awaited in fetch_reqs.await_args_list
    ]
    plugin_client = get_plugin_mock.await_args.kwargs['enrichment_client']
    assert isinstance(plugin_client, EnrichmentClient)
    assert all(client is plugin_client for client in req_clients)


def _plugin(plugin_id: str) -> Plugin:
    return Plugin(
        id=plugin_id,
        name='monorepo-plugin',
        repository_url='https://github.com/example/monorepo',
        owner='example',
        status=RepositoryStatus(archived=False, fork=False, stars=1),
        deployment=DeploymentInfo(
            on_central=False,
            on_example_oasis=False,
        ),
        project_kind='plugin',
        registry_visible=True,
        metadata_source='pyproject.toml',
    )
