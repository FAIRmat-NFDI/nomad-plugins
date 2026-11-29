![](https://github.com/FAIRmat-NFDI/nomad-plugins/actions/workflows/python-publish.yml/badge.svg)
![](https://img.shields.io/pypi/pyversions/nomad-plugins)
![](https://img.shields.io/pypi/l/nomad-plugins)
![](https://img.shields.io/pypi/v/nomad-plugins)

# NOMAD Plugins

A standalone catalogue generator for discovering NOMAD plugins.

## Using the catalogue generator

The `plugin-catalogue` CLI crawls public GitHub repositories for Python packages
that expose NOMAD plugin entry points or depend on NOMAD, and writes the discovered
metadata as JSON.

Discovery combines GitHub code searches with supplementary repository searches.
Repository results contribute only root `pyproject.toml` files with a NOMAD
entry-point table or a `nomad-lab` dependency. Overlapping results are processed
once; nested projects found by code search remain distinct catalogue entries.
Reviewed plugin owners also receive separate organization- or user-scoped
repository searches. Owner membership is a discovery hint, not an endorsement.
Reviewed curation adds official software/templates and optional manual project
seeds; live NOMAD deployment and PyPI checks enrich the exported records.

For catalogue auditing, `plugin-catalogue review` generates Markdown and CSV
reports with source links and before/after records. Review and approve updates
in GitHub. See
[reviewing catalogue updates](docs/catalogue_review.md).

An optional offline HTML view adds filters and side-by-side record details;
see [the browser view](docs/catalogue_review.md#optional-browser-view).

### Running the crawler

Install the package with e.g. pip:

```
pip install nomad-plugins
```

Inspect the packaged discovery queries without contacting GitHub:

```
plugin-catalogue queries
```

Run the crawler export:

```
plugin-catalogue crawl --output plugins.json
```

Validate a generated snapshot against the current model and committed JSON
Schema from the repository root:

```
plugin-catalogue validate --input plugins.json
```

The `crawl` and `queries` commands accept `--config <path>` to override the
packaged `plugin_catalogue_config.json`.
Use `--audit-searches` with `crawl` to list each query's candidates, exclusions,
overlaps, and final exported project kinds without changing the JSON output.

See the [configuration and diagnostics guide](docs/how_to/use_this_plugin.md)
for repository-search limits and exclusion reporting.

The crawler reads `GITHUB_TOKEN` or prompts for it with hidden input.

## Maintaining the catalogue

See the [maintainer guide](MAINTAINERS.md) for development, configuration,
schema changes, baseline updates, and refresh-workflow troubleshooting.

## Main contributors

| Name | E-mail     |
|------|------------|
| Hampus Näsström | [hampus.naesstroem@physik.hu-berlin.de](mailto:hampus.naesstroem@physik.hu-berlin.de)
