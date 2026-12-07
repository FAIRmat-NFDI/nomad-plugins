import asyncio
import logging
from collections.abc import Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass

from nomad_plugins.config import CatalogueConfig, load_catalogue_config
from nomad_plugins.discovery import discover_code_search_candidates
from nomad_plugins.enrichment import (
    EnrichmentClient,
    OasisURLs,
    fetch_nomad_deployment_requirements,
    package_exists_on_pypi,
)
from nomad_plugins.github import (
    GitHubClient,
    GitHubRepositoryDetails,
    GitHubSearchDiagnostics,
    GitHubSearchResultItem,
)
from nomad_plugins.models import DeploymentInfo, Plugin, RepositoryStatus
from nomad_plugins.pyproject import (
    PyProjectError,
    PyProjectTOML,
    parse_pyproject,
    project_path_from_pyproject_path,
)
from nomad_plugins.transform import (
    classify_project,
    derive_plugin_types,
    is_registry_visible,
    normalize_dependencies,
    sorted_unique,
    stable_plugin_id,
)

logger = logging.getLogger(__name__)
DEFAULT_FETCH_CONCURRENCY = 10


@dataclass(frozen=True)
class CrawlResult:
    plugins: list[Plugin]
    search_diagnostics: list[GitHubSearchDiagnostics]
    unique_candidate_count: int


async def get_toml_project(
    search_result: GitHubSearchResultItem,
    github_client: GitHubClient,
) -> PyProjectTOML | None:
    """Fetch and parse a pyproject found by GitHub code search."""
    try:
        project_path_from_pyproject_path(search_result.path)
    except PyProjectError:
        return None

    content = await github_client.fetch_text(str(search_result.url))
    try:
        return parse_pyproject(content, pyproject_path=search_result.path)
    except PyProjectError as exc:
        logger.warning(
            'Failed to parse pyproject.toml from %s: %s',
            search_result.url,
            exc,
        )
        return None


async def get_plugin(  # noqa: PLR0913
    *,
    item: GitHubSearchResultItem,
    github_client: GitHubClient,
    repository: GitHubRepositoryDetails,
    central_plugins: set[str],
    example_oasis_plugins: set[str],
    enrichment_client: EnrichmentClient | None = None,
) -> Plugin | None:
    """Build one public plugin record from a discovered pyproject."""
    project = await get_toml_project(item, github_client)
    if project is None:
        return None

    name = project.name
    if enrichment_client is not None:
        on_pypi = await enrichment_client.package_exists_on_pypi(name)
    else:
        on_pypi = await package_exists_on_pypi(name)
    entrypoints = project.entry_points.nomad_plugin if project.entry_points else []
    dependencies = normalize_dependencies(project.all_dependencies or set())
    repository_url = str(item.repository.html_url)
    project_kind = classify_project(
        name=name,
        description=project.description or '',
        repository_url=repository_url,
        project_path=project.project_path,
        dependencies=dependencies,
        has_entrypoints=bool(entrypoints),
    )

    return Plugin(
        id=stable_plugin_id(repository_url, project.project_path),
        name=name,
        description=project.description or '',
        repository_url=item.repository.html_url,
        documentation_url=project.urls.documentation,
        pypi_url=f'https://pypi.org/project/{name}/' if on_pypi else None,
        owner=repository.owner.login,
        owner_type=repository.owner.type,
        entrypoints=entrypoints,
        plugin_types=derive_plugin_types(entrypoint.type for entrypoint in entrypoints),
        dependencies=dependencies,
        status=RepositoryStatus(
            archived=repository.archived,
            fork=repository.fork,
            stars=repository.stargazers_count,
            created_at=repository.created_at,
            last_pushed_at=repository.pushed_at,
            default_branch=repository.default_branch,
            parent_repository_url=(
                repository.parent.html_url if repository.parent else None
            ),
            source_repository_url=(
                repository.source.html_url if repository.source else None
            ),
        ),
        deployment=DeploymentInfo(
            on_central=name in central_plugins,
            on_example_oasis=name in example_oasis_plugins,
        ),
        project_kind=project_kind,
        registry_visible=is_registry_visible(
            project_kind,
            archived=repository.archived,
            fork=repository.fork,
        ),
        metadata_source='pyproject.toml',
        discovery_warnings=sorted_unique(project.parsing_warnings),
        project_path=project.project_path,
        declared_repository_url=project.urls.repository,
        homepage_url=project.urls.homepage,
        issues_url=project.urls.issues,
        authors=project.authors or [],
        maintainers=project.maintainers or [],
    )


async def find_plugins(  # noqa: PLR0913
    token: str,
    *,
    config: CatalogueConfig | None = None,
    github_client: GitHubClient | None = None,
    enrichment_client: EnrichmentClient | None = None,
    max_concurrency: int = DEFAULT_FETCH_CONCURRENCY,
    on_progress: Callable[[int, int], None] | None = None,
) -> CrawlResult:
    """Find and retrieve NOMAD plugins with the configured code searches."""
    if max_concurrency < 1:
        raise ValueError('max_concurrency must be at least 1.')

    catalogue_config = config or load_catalogue_config()
    async with AsyncExitStack() as stack:
        active_github_client = github_client
        if active_github_client is None:
            active_github_client = await stack.enter_async_context(
                GitHubClient(token, max_concurrency=max_concurrency)
            )
        active_enrichment_client = enrichment_client
        if active_enrichment_client is None:
            active_enrichment_client = await stack.enter_async_context(
                EnrichmentClient(pypi_concurrency=max_concurrency)
            )
        return await _find_plugins(
            active_github_client,
            catalogue_config,
            enrichment_client=active_enrichment_client,
            max_concurrency=max_concurrency,
            on_progress=on_progress,
        )


async def _find_plugins(  # noqa: PLR0913
    github_client: GitHubClient,
    config: CatalogueConfig,
    *,
    enrichment_client: EnrichmentClient | None = None,
    max_concurrency: int = DEFAULT_FETCH_CONCURRENCY,
    on_progress: Callable[[int, int], None] | None = None,
) -> CrawlResult:
    if max_concurrency < 1:
        raise ValueError('max_concurrency must be at least 1.')

    example_task = fetch_nomad_deployment_requirements(
        OasisURLs.EXAMPLE.value,
        enrichment_client=enrichment_client,
    )
    central_task = fetch_nomad_deployment_requirements(
        OasisURLs.CENTRAL.value,
        enrichment_client=enrichment_client,
    )
    search_task = discover_code_search_candidates(github_client, config)
    example_oasis_plugins, central_plugins, search_data = await asyncio.gather(
        example_task,
        central_task,
        search_task,
    )
    search_items, search_diagnostics = search_data
    repository_names = sorted(
        {item.repository.full_name for item in search_items},
        key=str.casefold,
    )
    semaphore = asyncio.Semaphore(max_concurrency)

    async def fetch_repository_bounded(name: str) -> GitHubRepositoryDetails:
        async with semaphore:
            return await github_client.fetch_repository(name)

    repository_details = await asyncio.gather(
        *(fetch_repository_bounded(name) for name in repository_names)
    )
    repositories = dict(zip(repository_names, repository_details, strict=True))

    async def get_plugin_bounded(item: GitHubSearchResultItem) -> Plugin | None:
        async with semaphore:
            return await get_plugin(
                item=item,
                github_client=github_client,
                repository=repositories[item.repository.full_name],
                central_plugins=central_plugins,
                example_oasis_plugins=example_oasis_plugins,
                enrichment_client=enrichment_client,
            )

    tasks = [get_plugin_bounded(item) for item in search_items]

    plugins: dict[str, Plugin] = {}
    total = len(tasks)
    for completed, future in enumerate(asyncio.as_completed(tasks), start=1):
        plugin = await future
        if plugin:
            plugins[plugin.id] = plugin
        if on_progress is not None:
            on_progress(completed, total)

    return CrawlResult(
        plugins=[plugins[plugin_id] for plugin_id in sorted(plugins)],
        search_diagnostics=search_diagnostics,
        unique_candidate_count=len(search_items),
    )
