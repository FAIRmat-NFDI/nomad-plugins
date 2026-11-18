"""Compare catalogue snapshots without changing either input."""

import csv
import html
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

from nomad_plugins.catalogue import CatalogueSnapshot
from nomad_plugins.files import atomic_text_output
from nomad_plugins.transform import VISIBLE_PROJECT_KINDS

REVIEW_COLUMNS = (
    'Review group',
    'Name',
    'Stable ID',
    'Original stable ID',
    'Presence',
    'Change status',
    'Visibility',
    'Visibility reason',
    'Move basis',
    'Repository URL',
    'Original repository URL',
    'pyproject.toml URL',
    'Documentation URL',
    'PyPI URL',
    'Current kind',
    'Original kind',
    'Current plugin types',
    'Original plugin types',
    'Material changes',
    'Telemetry changes',
    'Audit flags',
    'Owner',
    'Owner type',
    'Archived',
    'Fork',
    'Entry point count',
    'Warnings',
    'Reference record',
    'Candidate record',
)
GROUP_GUIDE = {
    'Moved': 'A verified repository or project-path move, with both IDs and evidence.',
    'Reference plugin absent': 'A reference plugin is missing under its old ID. '
    'Investigate removal, a move, or a discovery gap.',
    'Hidden plugin': 'A plugin is retained in JSON but hidden by repository status '
    'or visibility policy.',
    'Potential link collision': 'Different repositories share a PyPI URL. '
    'This is a review cue, not proof of an error.',
    'New visible': 'A visible record was not in the reference snapshot.',
    'Changed metadata': 'Material metadata or handling changed relative '
    'to the reference.',
    'Other visible': 'A visible record not assigned to an earlier group.',
    'Hidden non-plugin': 'A non-plugin record is hidden by classification or status.',
    'Reference-only non-plugin': 'A non-plugin reference record is absent.',
}
GROUP_ORDER = tuple(GROUP_GUIDE)
TELEMETRY_FIELDS = frozenset(
    {
        'status.stars',
        'status.lastPushedAt',
        'status.activity',
        'deployment',
    }
)
CHANGE_LABELS = {
    'projectKind': 'Project kind',
    'pluginTypes': 'Plugin types',
    'entrypoints': 'Entry points',
    'registryVisible': 'Visibility',
    'status.archived': 'Archived status',
    'status.fork': 'Fork status',
}


@dataclass(frozen=True)
class ReviewMove:
    original_id: str
    current_id: str
    basis: str


def load_review_moves(path: Path | None) -> dict[str, ReviewMove]:
    """Load explicit, one-to-one ID moves for a particular comparison."""
    if path is None:
        return {}
    entries = json.loads(path.read_text(encoding='utf-8'))['moves']
    if not isinstance(entries, list):
        raise ValueError('Review moves must be a list.')
    moves = {}
    target_ids = set()
    for entry in entries:
        original_id, current_id, basis = (
            entry['originalId'],
            entry['currentId'],
            entry['basis'],
        )
        if not all(
            isinstance(value, str) and value.strip()
            for value in (original_id, current_id, basis)
        ):
            raise ValueError('Review moves require non-empty IDs and basis.')
        old_key, new_key = original_id.casefold(), current_id.casefold()
        if old_key == new_key or old_key in moves or new_key in target_ids:
            raise ValueError(
                f'Duplicate or self-referential move: {original_id} => {current_id}'
            )
        moves[old_key] = ReviewMove(original_id, current_id, basis)
        target_ids.add(new_key)
    return moves


def load_reference(path: Path) -> dict[str, dict]:
    """Read earlier snapshots without requiring the current schema version."""
    plugins = json.loads(path.read_text(encoding='utf-8'))['plugins']
    if not isinstance(plugins, list):
        raise ValueError('Reference plugins must be a list.')
    return _index_by_id(plugins, source='reference')


def compare_records(current: dict | None, reference: dict | None) -> list[dict]:
    """Report field changes; routine activity and deployment data are telemetry."""
    if current is None or reference is None:
        return []
    changes = []
    for key in sorted(current.keys() | reference.keys()):
        before, after = reference.get(key), current.get(key)
        if key == 'status':
            before, after = before or {}, after or {}
            values = [
                (f'status.{field}', before.get(field), after.get(field))
                for field in sorted(before.keys() | after.keys())
            ]
        else:
            values = [(key, before, after)]
        for field, old_value, new_value in values:
            if old_value != new_value:
                changes.append(
                    {
                        'field': field,
                        'before': old_value,
                        'after': new_value,
                        'category': 'telemetry'
                        if field in TELEMETRY_FIELDS
                        else 'material',
                    }
                )
    return changes


def build_review_rows(  # noqa: PLR0912, PLR0915
    snapshot: CatalogueSnapshot,
    *,
    reference: dict[str, dict] | None = None,
    moves: dict[str, ReviewMove] | None = None,
) -> list[dict[str, str]]:
    current = _current_records(snapshot)
    has_reference = reference is not None
    reference = reference or {}
    moves = moves or {}
    for original_id, move in moves.items():
        target_id = move.current_id.casefold()
        if original_id not in reference or original_id in current:
            raise ValueError(
                f'Review move source is not original-only: {move.original_id}'
            )
        if target_id not in current or target_id in reference:
            raise ValueError(
                f'Review move target is not current-only: {move.current_id}'
            )
    moves_by_current = {move.current_id.casefold(): move for move in moves.values()}
    pypi_repositories: dict[str, set[str]] = {}
    for plugin in current.values():
        if plugin.get('pypiUrl'):
            pypi_repositories.setdefault(plugin['pypiUrl'].casefold(), set()).add(
                plugin['repositoryUrl'].rstrip('/').casefold()
            )
    collisions = {url for url, repos in pypi_repositories.items() if len(repos) > 1}

    rows = []
    for stable_id in (current.keys() | reference.keys()) - moves.keys():
        move = moves_by_current.get(stable_id)
        plugin = current.get(stable_id)
        original = reference.get(move.original_id.casefold() if move else stable_id)
        source = plugin or original
        changes = compare_records(plugin, original)
        material = [
            change['field'] for change in changes if change['category'] == 'material'
        ]
        telemetry = [
            change['field'] for change in changes if change['category'] == 'telemetry'
        ]
        flags = [f'{CHANGE_LABELS.get(field, field)} changed' for field in material]
        if plugin and plugin.get('pypiUrl', '').casefold() in collisions:
            flags.append('PyPI URL shared by different repositories')
        if plugin and plugin.get('discoveryWarnings'):
            flags.append('Discovery warning')

        if move:
            presence, change_status = 'Moved ID', 'Moved'
        elif plugin and original:
            presence = 'Current and original'
            change_status = (
                'Changed'
                if material
                else 'Telemetry only'
                if telemetry
                else 'Unchanged'
            )
        elif plugin:
            presence = 'Current only'
            change_status = 'Added' if has_reference else 'Current'
        else:
            presence, change_status = 'Original only', 'Absent'

        if move:
            group = 'Moved'
        elif not plugin and original.get('projectKind') == 'plugin':
            group = 'Reference plugin absent'
        elif (
            plugin
            and plugin['projectKind'] == 'plugin'
            and not plugin['registryVisible']
        ):
            group = 'Hidden plugin'
        elif 'PyPI URL shared by different repositories' in flags:
            group = 'Potential link collision'
        elif change_status == 'Added' and plugin['registryVisible']:
            group = 'New visible'
        elif material:
            group = 'Changed metadata'
        elif plugin and plugin['registryVisible']:
            group = 'Other visible'
        elif plugin:
            group = 'Hidden non-plugin'
        else:
            group = 'Reference-only non-plugin'

        status = source.get('status', {})
        rows.append(
            {
                'Review group': group,
                'Name': source['name'],
                'Stable ID': source['id'],
                'Original stable ID': original['id'] if move else '',
                'Presence': presence,
                'Change status': change_status,
                'Visibility': ('Visible' if plugin['registryVisible'] else 'Hidden')
                if plugin
                else 'Absent',
                'Visibility reason': '; '.join(_visibility_reasons(plugin))
                if plugin
                else 'Not in candidate',
                'Move basis': move.basis if move else '',
                'Repository URL': source.get('repositoryUrl', ''),
                'Original repository URL': original.get('repositoryUrl', '')
                if original
                else '',
                'pyproject.toml URL': _pyproject_url(source),
                'Documentation URL': source.get('documentationUrl') or '',
                'PyPI URL': source.get('pypiUrl') or '',
                'Current kind': plugin['projectKind'] if plugin else '',
                'Original kind': original.get('projectKind', '') if original else '',
                'Current plugin types': ', '.join(plugin.get('pluginTypes') or [])
                if plugin
                else '',
                'Original plugin types': ', '.join(original.get('pluginTypes') or [])
                if original
                else '',
                'Material changes': ', '.join(material),
                'Telemetry changes': ', '.join(telemetry),
                'Audit flags': '; '.join(flags),
                'Owner': source.get('owner', ''),
                'Owner type': source.get('ownerType') or '',
                'Archived': str(status.get('archived', '')),
                'Fork': str(status.get('fork', '')),
                'Entry point count': str(len(source.get('entrypoints', []))),
                'Warnings': '; '.join(source.get('discoveryWarnings', [])),
                'Reference record': json.dumps(
                    original, ensure_ascii=False, sort_keys=True
                ),
                'Candidate record': json.dumps(
                    plugin, ensure_ascii=False, sort_keys=True
                ),
            }
        )
    order = {group: rank for rank, group in enumerate(GROUP_ORDER)}
    return sorted(
        rows,
        key=lambda row: (
            order[row['Review group']],
            row['Name'].casefold(),
            row['Stable ID'].casefold(),
        ),
    )


def build_review_payload(
    rows: list[dict[str, str]],
    snapshot: CatalogueSnapshot,
    *,
    reference: dict[str, dict] | None = None,
    baseline_commit: str | None = None,
) -> dict:
    current = _current_records(snapshot)
    originals = reference or {}
    records = []
    for row in rows:
        stable_id = row['Stable ID'].casefold()
        original_id = (row['Original stable ID'] or row['Stable ID']).casefold()
        plugin, original = current.get(stable_id), originals.get(original_id)
        records.append(
            {
                'id': stable_id,
                'row': row,
                'current': plugin,
                'reference': original,
                'changes': compare_records(plugin, original),
            }
        )
    return {
        'format': 'nomad-catalogue-comparison',
        'schemaVersion': snapshot.schema_version,
        'candidateUpdatedAt': snapshot.data_updated_at.isoformat()
        if snapshot.data_updated_at
        else None,
        'baselineCommit': baseline_commit,
        'hasReference': reference is not None,
        'records': records,
        'groups': [
            {'name': name, 'description': description}
            for name, description in GROUP_GUIDE.items()
        ],
        'summary': dict(Counter(row['Change status'] for row in rows)),
    }


def write_review_markdown(payload: dict, output: Path) -> None:
    lines = [
        '# Catalogue change report',
        '',
        'Review and approve this update in GitHub. This report does not change '
        'curation or certify plugin quality.',
        '',
        f'Baseline commit: {_markdown_value(payload["baselineCommit"])}.  ',
        f'Candidate dataUpdatedAt: {_markdown_value(payload["candidateUpdatedAt"])}.  ',
        f'Candidate schema: {_markdown_value(payload["schemaVersion"])}.',
        '',
    ]
    if not payload['hasReference']:
        lines.extend(
            [
                'No reference supplied: additions, absences, and changes '
                'cannot be determined.',
                '',
            ]
        )
    lines.extend(['| Change | Records |', '| --- | ---: |'])
    lines.extend(
        f'| {status} | {count} |'
        for status, count in sorted(payload['summary'].items())
    )
    hidden = sum(
        record['row']['Visibility'] == 'Hidden' for record in payload['records']
    )
    lines.extend(
        [
            '',
            f'Hidden candidate records: {hidden}. Inspect their handling reasons '
            'in the CSV report. Excluded candidates are reported '
            'in crawl diagnostics.',
            '',
        ]
    )
    attention = [
        record
        for record in payload['records']
        if record['row']['Change status'] in {'Added', 'Absent', 'Moved', 'Changed'}
        or record['row']['Warnings']
        or record['row']['Audit flags']
    ]
    if not attention:
        lines.extend(['No material changes or warnings.', ''])
    for record in attention:
        row = record['row']
        lines.extend(
            [
                f'## {_markdown_text(row["Stable ID"])}',
                '',
                f'{_markdown_text(row["Change status"])}; '
                f'{_markdown_text(row["Visibility"])}; '
                f'{_markdown_text(row["Current kind"] or row["Original kind"])}.',
                '',
                ' · '.join(
                    _markdown_link(row[key], label)
                    for key, label in (
                        ('Repository URL', 'Repository'),
                        ('pyproject.toml URL', 'Source metadata'),
                        ('Original repository URL', 'Reference repository'),
                    )
                    if row[key]
                ),
                '',
            ]
        )
        for label in ('Visibility reason', 'Move basis', 'Warnings', 'Audit flags'):
            if row[label]:
                lines.extend([f'{label}: {_markdown_text(row[label])}', ''])
        material = [
            change for change in record['changes'] if change['category'] == 'material'
        ]
        if material:
            lines.extend(['| Field | Reference | Candidate |', '| --- | --- | --- |'])
            lines.extend(
                f'| {_markdown_text(change["field"])} '
                f'| {_markdown_value(change["before"])} '
                f'| {_markdown_value(change["after"])} |'
                for change in material
            )
            lines.append('')
    lines.extend(
        [
            '## Acting on findings',
            '',
            'Use a manual project seed for a missing valid project, '
            '`excludeCandidates` '
            'for an exclusion, URL suppression for a bad link, or a tested policy fix '
            'for classification/visibility. A seed does not force public visibility. '
            'Regenerate the candidate after corrections; '
            'do not hand-edit generated records.',
            '',
            'Activity/deployment changes are telemetry, not automatic reasons to '
            'include, exclude, or reapprove a project. CSV includes full '
            'before/after records for every ID. These checks are deterministic '
            'and require no AI.',
            '',
        ]
    )
    with atomic_text_output(output) as stream:
        stream.write('\n'.join(lines))


def write_review_csv(rows: list[dict[str, str]], output: Path) -> None:
    with atomic_text_output(output, encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=REVIEW_COLUMNS)
        writer.writeheader()
        writer.writerows(
            {column: _safe_csv_value(row[column]) for column in REVIEW_COLUMNS}
            for row in rows
        )


def review_summary(rows: list[dict[str, str]]) -> dict[str, int]:
    return dict(Counter(row['Review group'] for row in rows))


def _current_records(snapshot: CatalogueSnapshot) -> dict[str, dict]:
    return _index_by_id(
        [
            plugin.model_dump(mode='json', by_alias=True, exclude_none=True)
            for plugin in snapshot.plugins
        ],
        source='candidate',
    )


def _index_by_id(rows: list[dict], *, source: str) -> dict[str, dict]:
    indexed = {}
    for row in rows:
        stable_id = row['id']
        if not isinstance(stable_id, str) or not stable_id.strip():
            raise ValueError(f'Missing stable ID in {source}.')
        key = stable_id.casefold()
        if key in indexed:
            raise ValueError(f'Duplicate stable ID in {source}: {stable_id}')
        indexed[key] = row
    return indexed


def _visibility_reasons(plugin: dict) -> list[str]:
    if plugin['registryVisible']:
        return ['Allowed project kind; not archived or a fork']
    reasons = []
    if plugin.get('status', {}).get('archived'):
        reasons.append('archived repository')
    if plugin.get('status', {}).get('fork'):
        reasons.append('fork')
    if plugin['projectKind'] not in VISIBLE_PROJECT_KINDS:
        reasons.append(f'project kind: {plugin["projectKind"]}')
    return reasons or ['visibility policy requires review']


def _pyproject_url(plugin: dict) -> str:
    if plugin.get('metadataSource') == 'crawler-config':
        return ''
    repository_url = plugin.get('repositoryUrl', '').rstrip('/')
    branch = plugin.get('status', {}).get('defaultBranch')
    if not repository_url or not branch:
        return ''
    project_path = plugin['id'].partition('#')[2]
    parts = [part for part in project_path.split('/') if part] + ['pyproject.toml']
    encoded_path = '/'.join(quote(part, safe='') for part in parts)
    return f'{repository_url}/blob/{quote(branch, safe="")}/{encoded_path}'


def _safe_csv_value(value: str) -> str:
    return f"'{value}" if value.lstrip().startswith(('=', '+', '-', '@')) else value


def _markdown_text(value: str) -> str:
    escaped = html.escape(value).replace('\\', '\\\\')
    for character in ('`', '*', '_', '[', ']', '|', '#'):
        escaped = escaped.replace(character, f'\\{character}')
    return escaped.replace('\r', '').replace('\n', '<br>')


def _markdown_value(value: object) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return _markdown_text(text)


def _markdown_link(url: str, label: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {'https', 'http'} or not parsed.netloc:
        return ''
    return f'[{label}]({quote(url, safe=":/#?=&%+@")})'
