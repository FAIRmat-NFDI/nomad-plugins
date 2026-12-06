from enum import Enum

import httpx

from nomad_plugins.pyproject import parse_requirement_name


class OasisURLs(Enum):
    CENTRAL = (
        'https://gitlab.mpcdf.mpg.de/nomad-lab/nomad-distro/-/raw/main/requirements.txt'
    )
    EXAMPLE = (
        'https://gitlab.mpcdf.mpg.de/nomad-lab/nomad-distro/-/raw/'
        'test-oasis/requirements.txt'
    )


async def fetch_nomad_deployment_requirements(
    requirements_url: str,
) -> set[str]:
    """Fetch package names from a NOMAD deployment requirements file."""
    response = await fetch_page_async(requirements_url)
    if response:
        return {
            dependency_name
            for line in response.text.splitlines()[2:]
            if line.strip() and not line.lstrip().startswith('#')
            if (dependency_name := parse_requirement_name(line)) is not None
        }
    return set()


async def package_exists_on_pypi(package_name: str) -> bool:
    """Return whether PyPI currently has a project with this name."""
    async with httpx.AsyncClient() as client:
        try:
            url = f'https://pypi.org/pypi/{package_name}/json'
            response = await client.head(url)
            return response.status_code == 200  # noqa: PLR2004
        except httpx.RequestError:
            return False


async def fetch_page_async(
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
) -> httpx.Response | None:
    """Fetch a non-GitHub page used by the current enrichment logic."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(url, headers=headers, params=params)
            response.raise_for_status()
            return response
        except (httpx.HTTPStatusError, httpx.RequestError):
            return None
