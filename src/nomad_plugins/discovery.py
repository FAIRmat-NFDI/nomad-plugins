from nomad_plugins.config import CatalogueConfig
from nomad_plugins.github import (
    GitHubClient,
    GitHubError,
    GitHubSearchDiagnostics,
    GitHubSearchIncompleteError,
    GitHubSearchResultItem,
)
from nomad_plugins.pyproject import PyProjectError, project_path_from_pyproject_path

# The following repositories are not actual plugins.
EXCLUDED_REPOS = {
    'nomad-coe/nomad',
    'FAIRmat-NFDI/cookiecutter-nomad-plugin',
    'FAIRmat-NFDI/pynxtools-plugin-template',
}


async def discover_code_search_candidates(
    github_client: GitHubClient,
    config: CatalogueConfig,
) -> tuple[list[GitHubSearchResultItem], list[GitHubSearchDiagnostics]]:
    candidates: dict[tuple[str, str], GitHubSearchResultItem] = {}
    diagnostics: list[GitHubSearchDiagnostics] = []
    excluded_repositories = {repository.casefold() for repository in EXCLUDED_REPOS}

    for query in config.github.code_search_queries:
        try:
            result = await github_client.search_code(
                query,
                request_delay_seconds=config.github.code_search_request_delay_seconds,
            )
        except GitHubSearchIncompleteError:
            raise
        except GitHubError as exc:
            raise GitHubError(
                f'GitHub code search failed for query {query!r}: {exc}'
            ) from exc
        diagnostics.append(result.diagnostics)
        for item in result.items:
            if item.repository.full_name.casefold() in excluded_repositories:
                continue
            try:
                key = code_search_candidate_key(item)
            except PyProjectError:
                continue
            candidates.setdefault(key, item)

    return (
        [candidates[key] for key in sorted(candidates)],
        diagnostics,
    )


def code_search_candidate_key(item: GitHubSearchResultItem) -> tuple[str, str]:
    project_path = project_path_from_pyproject_path(item.path)
    return (item.repository.full_name.casefold(), project_path or '')
