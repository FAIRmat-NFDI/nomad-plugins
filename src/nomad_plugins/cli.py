import asyncio
import json
from pathlib import Path

import click

from nomad_plugins.catalogue import (
    DEFAULT_SCHEMA_PATH,
    build_catalogue_snapshot,
    validate_catalogue_file,
    write_catalogue_snapshot,
)
from nomad_plugins.config import load_catalogue_config
from nomad_plugins.crawler import Plugin, SearchCandidateAudit, find_plugins
from nomad_plugins.review import (
    build_review_payload,
    build_review_rows,
    load_reference,
    load_review_moves,
    review_summary,
    write_review_csv,
    write_review_markdown,
)
from nomad_plugins.review_html import write_review_html


@click.group()
def main() -> None:
    """Tools for working with the NOMAD plugin catalogue."""


@main.command()
@click.option(
    '--config',
    'config_path',
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Optional path to a catalogue configuration JSON file.',
)
@click.option(
    '--github-token',
    prompt='GitHub personal access token',
    help='Your GitHub personal access token to use when querying for plugins.',
    envvar='GITHUB_TOKEN',
    hide_input=True,
)
@click.option(
    '--output',
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help='Path where the catalogue snapshot JSON should be written.',
)
@click.option(
    '--audit-searches',
    is_flag=True,
    help='List each search result, its discovery outcome, and final project kind.',
)
def crawl(
    config_path: Path | None,
    github_token: str,
    output: Path,
    audit_searches: bool,
) -> None:
    """Crawl plugin metadata and write a catalogue snapshot as JSON."""
    try:
        config = load_catalogue_config(config_path)
        result = asyncio.run(find_plugins(github_token, config=config))
        snapshot = build_catalogue_snapshot(
            result.plugins,
            data_updated_at=(
                result.activity_window.end if result.activity_window else None
            ),
            activity_window=result.activity_window,
        )
        write_catalogue_snapshot(snapshot, output)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    plugins_by_id = {plugin.id.casefold(): plugin for plugin in result.plugins}
    for query_diagnostics in result.search_diagnostics:
        diagnostics = query_diagnostics.search
        click.echo(
            f'GitHub code search {diagnostics.query!r}: received '
            f'{diagnostics.fetched_count} result item(s) across '
            f'{diagnostics.page_count} page(s); latest reported total: '
            f'{diagnostics.total_count}.'
        )
        if audit_searches:
            _print_search_audit(query_diagnostics.candidates, plugins_by_id)
    for query_diagnostics in result.repository_search_diagnostics:
        diagnostics = query_diagnostics.search
        click.echo(
            f'GitHub repository search {diagnostics.query!r}: received '
            f'{diagnostics.fetched_count} result item(s) across '
            f'{diagnostics.page_count} page(s); latest reported total: '
            f'{diagnostics.total_count}; considered: '
            f'{query_diagnostics.considered_count}; accepted: '
            f'{query_diagnostics.accepted_count}; existing code candidates: '
            f'{query_diagnostics.existing_candidate_count}; excluded: '
            f'{query_diagnostics.excluded_count}; missing root pyproject: '
            f'{query_diagnostics.missing_pyproject_count}; invalid pyproject: '
            f'{query_diagnostics.invalid_pyproject_count}; no NOMAD signal: '
            f'{query_diagnostics.no_signal_count}; '
            f'candidate cap reached: {diagnostics.candidate_limit_reached}; '
            f'GitHub result window exceeded: {diagnostics.result_limit_reached}; '
            f'incomplete_results: {diagnostics.incomplete_results}.'
        )
        if diagnostics.candidate_limit_reached or diagnostics.result_limit_reached:
            click.echo(
                f'Warning: repository search {diagnostics.query!r} is bounded; '
                'these results are not an exhaustive repository inventory.',
                err=True,
            )
        if audit_searches:
            _print_search_audit(query_diagnostics.candidates, plugins_by_id)
    if result.activity_window is not None:
        repository_count = len(
            {plugin.id.split('#', 1)[0] for plugin in result.plugins}
        )
        click.echo(
            f'GitHub repository activity: {repository_count} unique repositories; '
            f'GraphQL cost: {result.activity_query_cost} point(s); '
            f'window: {result.activity_window.start.isoformat()} to '
            f'{result.activity_window.end.isoformat()}.'
        )
    click.echo(f'Unique pyproject.toml candidates: {result.unique_candidate_count}.')
    click.echo(f'Wrote {len(result.plugins)} plugins to {output}')


def _print_search_audit(
    candidates: tuple[SearchCandidateAudit, ...],
    plugins_by_id: dict[str, Plugin],
) -> None:
    click.echo(f'  Candidate audit ({len(candidates)} result item(s)):')
    for candidate in sorted(
        candidates,
        key=lambda entry: (entry.outcome, entry.candidate.casefold()),
    ):
        plugin = plugins_by_id.get(candidate.candidate.casefold())
        final_status = (
            f'exported as {plugin.project_kind}' if plugin else 'not exported'
        )
        click.echo(f'    {candidate.outcome}: {candidate.candidate} ({final_status})')


@main.command()
@click.option(
    '--config',
    'config_path',
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Optional path to a catalogue configuration JSON file.',
)
def queries(config_path: Path | None) -> None:
    """Print the effective GitHub discovery configuration."""
    try:
        config = load_catalogue_config(config_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        json.dumps(
            config.model_dump(mode='json', by_alias=True),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )


@main.command()
@click.option(
    '--input',
    'input_path',
    required=True,
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Catalogue snapshot JSON to validate.',
)
@click.option(
    '--schema',
    'schema_path',
    default=DEFAULT_SCHEMA_PATH,
    show_default=True,
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Committed catalogue JSON Schema to validate against.',
)
def validate(input_path: Path, schema_path: Path) -> None:
    """Validate a catalogue snapshot against the current model and JSON Schema."""
    try:
        snapshot = validate_catalogue_file(input_path, schema_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        f'Validated catalogue snapshot with {len(snapshot.plugins)} record(s) '
        f'in {input_path}.'
    )


@main.command('review')
@click.option(
    '--input',
    'input_path',
    required=True,
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Current catalogue snapshot JSON.',
)
@click.option(
    '--reference',
    'reference_path',
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Optional earlier catalogue JSON to compare by stable ID.',
)
@click.option(
    '--baseline-commit',
    help='Git commit containing the reference snapshot, recorded in the report.',
)
@click.option(
    '--moves',
    'moves_path',
    type=click.Path(path_type=Path, dir_okay=False, exists=True),
    help='Optional JSON of verified original-to-current ID moves.',
)
@click.option(
    '--csv-output',
    type=click.Path(path_type=Path, dir_okay=False),
    help='Also write the complete comparison as CSV.',
)
@click.option(
    '--html-output',
    type=click.Path(path_type=Path, dir_okay=False),
    help='Also write an optional read-only HTML view of the comparison.',
)
@click.option(
    '--output',
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help='Report to write: .md, .csv, or .html.',
)
def review(  # noqa: PLR0913
    *,
    input_path: Path,
    reference_path: Path | None,
    baseline_commit: str | None,
    moves_path: Path | None,
    csv_output: Path | None,
    html_output: Path | None,
    output: Path,
) -> None:
    """Compare snapshots for GitHub review, including hidden and absent records."""
    try:
        if output.suffix.lower() not in {'.md', '.csv', '.html', '.htm'}:
            raise ValueError('Report output must be .md, .csv, or .html.')
        if csv_output and csv_output.suffix.lower() != '.csv':
            raise ValueError('--csv-output must be .csv.')
        if html_output and html_output.suffix.lower() not in {'.html', '.htm'}:
            raise ValueError('--html-output must be .html or .htm.')
        paths = [input_path, reference_path, moves_path]
        outputs = [output, *[path for path in (csv_output, html_output) if path]]
        resolved = [path.resolve() for path in outputs]
        if len(set(resolved)) != len(resolved) or any(
            path.resolve() in resolved for path in paths if path is not None
        ):
            raise ValueError(
                'Report outputs must be distinct from each other and inputs.'
            )
        if baseline_commit and reference_path is None:
            raise ValueError('--baseline-commit requires --reference.')
        snapshot = validate_catalogue_file(input_path)
        reference = load_reference(reference_path) if reference_path else None
        moves = load_review_moves(moves_path)
        rows = build_review_rows(snapshot, reference=reference, moves=moves)
        payload = build_review_payload(
            rows, snapshot, reference=reference, baseline_commit=baseline_commit
        )
        if output.suffix.lower() == '.md':
            write_review_markdown(payload, output)
        elif output.suffix.lower() in {'.html', '.htm'}:
            write_review_html(payload, output)
        else:
            write_review_csv(rows, output)
        if csv_output:
            write_review_csv(rows, csv_output)
        if html_output:
            write_review_html(payload, html_output)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f'Wrote {len(rows)} review rows to {output}.')
    for group, count in review_summary(rows).items():
        click.echo(f'  {group}: {count}')


if __name__ == '__main__':
    main()
