import copy
import csv
import json
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from pydantic import HttpUrl

from nomad_plugins.catalogue import build_catalogue_snapshot, write_catalogue_snapshot
from nomad_plugins.cli import main
from nomad_plugins.crawler import DeploymentInfo, Plugin, RepositoryStatus
from nomad_plugins.review import (
    ReviewMove,
    build_review_payload,
    build_review_rows,
    load_reference,
    load_review_moves,
    write_review_csv,
    write_review_markdown,
)


def _plugin(name='parser', *, visible=True, archived=False, fork=False):
    return Plugin(
        id=f'github.com/example/{name}',
        name=name,
        repository_url=f'https://github.com/example/{name}',
        owner='example',
        status=RepositoryStatus(
            archived=archived, fork=fork, stars=0, default_branch='main'
        ),
        deployment=DeploymentInfo(on_central=False, on_example_oasis=False),
        project_kind='plugin',
        registry_visible=visible,
        metadata_source='pyproject.toml',
    )


def _reference(snapshot):
    return {
        plugin.id: plugin.model_dump(mode='json', by_alias=True, exclude_none=True)
        for plugin in snapshot.plugins
    }


def test_includes_hidden_absent_and_new_records_with_source_links():
    snapshot = build_catalogue_snapshot(
        [_plugin('hidden', visible=False, archived=True), _plugin('new')]
    )
    reference = _reference(build_catalogue_snapshot([_plugin('old')]))
    rows = build_review_rows(snapshot, reference=reference)
    assert [row['Review group'] for row in rows] == [
        'Reference plugin absent',
        'Hidden plugin',
        'New visible',
    ]
    assert rows[0]['Change status'] == 'Absent'
    assert rows[1]['Change status'] == 'Added'
    assert rows[1]['Visibility reason'] == 'archived repository'
    assert rows[1]['pyproject.toml URL'].endswith('/blob/main/pyproject.toml')
    assert all('Original catalogue URL' not in row for row in rows)


@pytest.mark.parametrize('reference,expected', [(None, 'Current'), ({}, 'Added')])
def test_no_reference_is_distinct_from_empty_reference(reference, expected):
    snapshot = build_catalogue_snapshot([_plugin()])
    rows = build_review_rows(snapshot, reference=reference)
    payload = build_review_payload(rows, snapshot, reference=reference)
    assert rows[0]['Change status'] == expected
    assert payload['hasReference'] is (reference is not None)


@pytest.mark.parametrize('field', ['registryVisible', 'status.archived', 'status.fork'])
@pytest.mark.parametrize('before,after', [(False, True), (True, False)])
@pytest.mark.parametrize('visible', [False, True])
def test_status_changes_are_flagged_in_both_directions(field, before, after, visible):
    plugin = _plugin(visible=visible)
    reference = _reference(build_catalogue_snapshot([plugin]))
    old = reference[plugin.id]
    if field.startswith('status.'):
        key = field.split('.')[1]
        old['status'][key] = before
        setattr(plugin.status, key, after)
    else:
        old[field] = before
        plugin.registry_visible = after
    snapshot = build_catalogue_snapshot([plugin])
    row = build_review_rows(snapshot, reference=reference)[0]
    assert row['Change status'] == 'Changed'
    assert field in row['Material changes']
    assert 'changed' in row['Audit flags']
    change = build_review_payload([row], snapshot, reference=reference)['records'][0][
        'changes'
    ][0]
    assert change['before'] is before
    assert change['after'] is after


@pytest.mark.parametrize(
    'field,new_value',
    [
        ('name', 'New name'),
        ('description', 'New description'),
        ('pluginTypes', ['schema']),
        ('dependencies', ['nomad-lab']),
        ('documentationUrl', 'https://example.com/docs'),
        (
            'entrypoints',
            [{'name': 'parser', 'type': 'parser', 'module': 'package:parser'}],
        ),
        ('discoveryWarnings', ['Unknown type']),
    ],
)
def test_material_fields_have_before_after_context(tmp_path, field, new_value):
    snapshot = build_catalogue_snapshot([_plugin()])
    reference = _reference(snapshot)
    reference[snapshot.plugins[0].id][field] = new_value
    original = copy.deepcopy(reference)
    payload = build_review_payload(
        build_review_rows(snapshot, reference=reference), snapshot, reference=reference
    )
    assert payload['summary'] == {'Changed': 1}
    assert payload['records'][0]['changes'][0]['field'] == field
    write_review_markdown(payload, tmp_path / 'report.md')
    assert field in (tmp_path / 'report.md').read_text()
    assert reference == original


def test_telemetry_is_separate_and_regrouping_does_not_change_evidence(tmp_path):
    snapshot = build_catalogue_snapshot([_plugin()])
    reference = _reference(snapshot)
    reference[snapshot.plugins[0].id]['status']['stars'] = 3
    reference[snapshot.plugins[0].id]['status']['activity'] = {'totalCommitCount': 12}
    reference[snapshot.plugins[0].id]['deployment']['onCentral'] = True
    rows = build_review_rows(snapshot, reference=reference)
    assert rows[0]['Change status'] == 'Telemetry only'
    assert not rows[0]['Audit flags']
    payload = build_review_payload(rows, snapshot, reference=reference)
    evidence = copy.deepcopy(payload['records'][0]['changes'])
    rows[0]['Review group'] = 'Presentation only'
    assert (
        build_review_payload(rows, snapshot, reference=reference)['records'][0][
            'changes'
        ]
        == evidence
    )
    write_review_markdown(payload, tmp_path / 'report.md')
    content = (tmp_path / 'report.md').read_text()
    assert 'Telemetry only | 1' in content
    assert 'No material changes or warnings.' in content


def test_move_combines_verified_ids_without_guessing_names():
    snapshot = build_catalogue_snapshot([_plugin('new')])
    reference = _reference(build_catalogue_snapshot([_plugin('old')]))
    old, new = 'github.com/example/old', 'github.com/example/new'
    assert {
        row['Stable ID'] for row in build_review_rows(snapshot, reference=reference)
    } == {old, new}
    rows = build_review_rows(
        snapshot,
        reference=reference,
        moves={old: ReviewMove(old, new, 'Verified redirect')},
    )
    assert len(rows) == 1
    assert rows[0]['Original stable ID'] == old
    assert rows[0]['Review group'] == 'Moved'
    assert rows[0]['Move basis'] == 'Verified redirect'
    with pytest.raises(ValueError, match='source is not original-only'):
        build_review_rows(
            snapshot, moves={old: ReviewMove(old, new, 'Verified redirect')}
        )


@pytest.mark.parametrize(
    'entries',
    [
        'invalid',
        [{'originalId': 'old', 'currentId': 'old', 'basis': 'move'}],
        [{'originalId': 'old', 'currentId': 'new', 'basis': ''}],
        [{'originalId': 'old', 'currentId': 'new', 'basis': 'move'}] * 2,
    ],
)
def test_move_loader_rejects_invalid_mappings(tmp_path, entries):
    path = tmp_path / 'moves.json'
    path.write_text(json.dumps({'moves': entries}))
    with pytest.raises(ValueError):
        load_review_moves(path)


def test_pypi_collision_is_not_duplicate_merging():
    first, second = _plugin('first'), _plugin('second')
    first.pypi_url = second.pypi_url = HttpUrl('https://pypi.org/project/shared/')
    rows = build_review_rows(build_catalogue_snapshot([first, second]))
    assert {row['Stable ID'] for row in rows} == {first.id, second.id}
    assert all(row['Review group'] == 'Potential link collision' for row in rows)


def test_csv_retains_hidden_records_and_protects_formula_values(tmp_path):
    plugin = _plugin(visible=False, archived=True)
    plugin.name = '=formula'
    output = tmp_path / 'report.csv'
    rows = build_review_rows(build_catalogue_snapshot([plugin]))
    write_review_csv(rows, output)
    with output.open(encoding='utf-8-sig', newline='') as stream:
        row = next(csv.DictReader(stream))
    assert row['Name'] == "'=formula"
    assert row['Visibility'] == 'Hidden'
    assert 'Reviewer verdict' not in row
    assert json.loads(row['Candidate record'])['registryVisible'] is False
    assert json.loads(row['Reference record']) is None


def test_reports_preserve_long_values_and_complete_record_evidence(tmp_path):
    snapshot = build_catalogue_snapshot([_plugin()])
    reference = _reference(snapshot)
    description = 'reference description ' * 100 + 'END OF REFERENCE'
    reference[snapshot.plugins[0].id]['description'] = description
    rows = build_review_rows(snapshot, reference=reference)
    payload = build_review_payload(rows, snapshot, reference=reference)
    report, csv_output = tmp_path / 'report.md', tmp_path / 'report.csv'
    write_review_markdown(payload, report)
    write_review_csv(rows, csv_output)
    content = report.read_text(encoding='utf-8')
    assert 'END OF REFERENCE' in content
    assert 'HTML' not in content
    with csv_output.open(encoding='utf-8-sig', newline='') as stream:
        row = next(csv.DictReader(stream))
    assert json.loads(row['Reference record']) == reference[snapshot.plugins[0].id]
    assert json.loads(row['Candidate record']) == payload['records'][0]['current']


def test_csv_preserves_complete_evidence_for_added_and_absent_ids(tmp_path):
    snapshot = build_catalogue_snapshot([_plugin('new')])
    reference = _reference(build_catalogue_snapshot([_plugin('old')]))
    rows = build_review_rows(snapshot, reference=reference)
    output = tmp_path / 'report.csv'
    write_review_csv(rows, output)
    with output.open(encoding='utf-8-sig', newline='') as stream:
        records = {row['Change status']: row for row in csv.DictReader(stream)}
    assert json.loads(records['Added']['Candidate record'])['name'] == 'new'
    assert json.loads(records['Added']['Reference record']) is None
    assert json.loads(records['Absent']['Reference record'])['name'] == 'old'
    assert json.loads(records['Absent']['Candidate record']) is None


def test_reports_are_deterministic_and_escape_untrusted_metadata(tmp_path):
    snapshot = build_catalogue_snapshot([_plugin()])
    reference = _reference(snapshot)
    reference[snapshot.plugins[0].id]['description'] = (
        '<script>bad</script> | [bad](javascript:alert(1))\n# heading'
    )
    payload = build_review_payload(
        build_review_rows(snapshot, reference=reference),
        snapshot,
        reference=reference,
        baseline_commit='abc1234',
    )
    first, second = tmp_path / 'one.md', tmp_path / 'two.md'
    write_review_markdown(payload, first)
    write_review_markdown(payload, second)
    assert first.read_bytes() == second.read_bytes()
    assert '<script>' not in first.read_text()
    assert '\\|' in first.read_text()
    assert 'abc1234' in first.read_text()


@pytest.mark.parametrize('extension', ['md', 'csv'])
def test_cli_compares_without_credentials_and_preserves_inputs(tmp_path, extension):
    snapshot = build_catalogue_snapshot([_plugin()])
    source, reference = tmp_path / 'candidate.json', tmp_path / 'reference.json'
    write_catalogue_snapshot(snapshot, source)
    write_catalogue_snapshot(snapshot, reference)
    notes = tmp_path / 'catalogue-review.json'
    notes.write_text('local notes')
    before = {path: path.read_bytes() for path in (source, reference, notes)}
    report, csv_output = tmp_path / f'report.{extension}', tmp_path / 'detail.csv'
    result = CliRunner().invoke(
        main,
        [
            'review',
            '--input',
            str(source),
            '--reference',
            str(reference),
            '--baseline-commit',
            'abc1234',
            '--output',
            str(report),
            '--csv-output',
            str(csv_output),
        ],
    )
    assert result.exit_code == 0, result.output
    assert report.exists() and csv_output.exists()
    assert {path: path.read_bytes() for path in before} == before


@pytest.mark.parametrize('option', ['--previous', '--audit-findings'])
def test_notebook_options_are_removed(option):
    result = CliRunner().invoke(main, ['review', option, 'notes.json'])
    assert result.exit_code != 0
    assert 'No such option' in result.output


def test_review_rejects_output_overwriting_input(tmp_path):
    source = tmp_path / 'candidate.json'
    write_catalogue_snapshot(build_catalogue_snapshot([_plugin()]), source)
    before = source.read_bytes()
    result = CliRunner().invoke(
        main,
        [
            'review',
            '--input',
            str(source),
            '--output',
            str(tmp_path / 'out.md'),
            '--csv-output',
            str(source),
        ],
    )
    assert result.exit_code != 0
    assert source.read_bytes() == before


def test_failed_report_preserves_existing_output(tmp_path):
    source, output = tmp_path / 'candidate.json', tmp_path / 'report.md'
    write_catalogue_snapshot(build_catalogue_snapshot([_plugin()]), source)
    output.write_text('previous report')
    with patch('nomad_plugins.files.os.replace', side_effect=OSError('failed')):
        result = CliRunner().invoke(
            main, ['review', '--input', str(source), '--output', str(output)]
        )
    assert result.exit_code != 0
    assert output.read_text() == 'previous report'
    assert not list(tmp_path.glob('.*.tmp'))


def test_reference_loader_rejects_duplicate_ids(tmp_path):
    path = tmp_path / 'reference.json'
    path.write_text(json.dumps({'plugins': [{'id': 'a'}, {'id': 'A'}]}))
    with pytest.raises(ValueError, match='Duplicate stable ID'):
        load_reference(path)
