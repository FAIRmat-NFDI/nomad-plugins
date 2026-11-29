import csv
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from nomad_plugins.catalogue import build_catalogue_snapshot, write_catalogue_snapshot
from nomad_plugins.cli import main
from nomad_plugins.crawler import DeploymentInfo, Plugin, RepositoryStatus
from nomad_plugins.review import build_review_payload, build_review_rows
from nomad_plugins.review_html import write_review_html


def _snapshot():
    return build_catalogue_snapshot(
        [
            Plugin(
                id='github.com/example/parser',
                name='parser',
                description='</script><script>alert("metadata")</script>',
                repository_url='https://github.com/example/parser',
                owner='example',
                status=RepositoryStatus(archived=False, fork=False, stars=0),
                deployment=DeploymentInfo(on_central=False, on_example_oasis=False),
                project_kind='plugin',
                registry_visible=True,
                metadata_source='pyproject.toml',
            )
        ]
    )


def test_html_is_read_only_offline_and_escapes_metadata(tmp_path):
    snapshot = _snapshot()
    payload = build_review_payload(build_review_rows(snapshot), snapshot)
    output = tmp_path / 'index.html'
    write_review_html(payload, output)
    content = output.read_text()
    assert '<script>alert' not in content
    assert '__REVIEW_' not in content
    assert '<script src=' not in content
    assert 'localStorage' not in content
    assert 'Import review' not in content
    assert 'Reviewer verdict' not in content
    assert 'fetch(' not in content
    encoded = re.search(r'id="review-data">(.*?)</script>', content, re.DOTALL)
    assert encoded is not None
    assert json.loads(encoded[1]) == payload
    again = tmp_path / 'again.html'
    write_review_html(payload, again)
    assert again.read_bytes() == output.read_bytes()


def test_html_uses_the_same_comparison_as_markdown_and_csv(tmp_path):
    snapshot = _snapshot()
    source, reference = tmp_path / 'candidate.json', tmp_path / 'reference.json'
    write_catalogue_snapshot(snapshot, source)
    reference_data = snapshot.model_dump(mode='json', by_alias=True, exclude_none=True)
    reference_data['plugins'][0]['description'] = 'Reference description'
    reference.write_text(json.dumps(reference_data), encoding='utf-8')
    original_bytes = source.read_bytes()
    report, csv_output, html = (
        tmp_path / 'report.md',
        tmp_path / 'report.csv',
        tmp_path / 'index.html',
    )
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
            '--html-output',
            str(html),
        ],
    )
    assert result.exit_code == 0, result.output
    encoded = re.search(r'id="review-data">(.*?)</script>', html.read_text(), re.DOTALL)
    payload = json.loads(encoded[1])
    assert payload['summary'] == {'Changed': 1}
    assert payload['baselineCommit'] == 'abc1234'
    assert '| Changed | 1 |' in report.read_text()
    with csv_output.open(encoding='utf-8-sig', newline='') as stream:
        row = next(csv.DictReader(stream))
    assert json.loads(row['Candidate record']) == payload['records'][0]['current']
    assert json.loads(row['Reference record']) == payload['records'][0]['reference']
    assert source.read_bytes() == original_bytes


@pytest.mark.parametrize('suffix', ['.html', '.htm'])
def test_html_can_be_requested_as_the_primary_output(tmp_path, suffix):
    source, output = tmp_path / 'candidate.json', tmp_path / f'index{suffix}'
    write_catalogue_snapshot(_snapshot(), source)
    result = CliRunner().invoke(
        main,
        [
            'review',
            '--input',
            str(source),
            '--output',
            str(output),
        ],
    )
    assert result.exit_code == 0, result.output
    assert 'Catalogue change report' in output.read_text()


def test_html_cannot_overwrite_the_input_or_another_report(tmp_path):
    source = tmp_path / 'candidate.html'
    write_catalogue_snapshot(_snapshot(), source)
    before = source.read_bytes()
    output = tmp_path / 'report.md'
    result = CliRunner().invoke(
        main,
        [
            'review',
            '--input',
            str(source),
            '--output',
            str(output),
            '--html-output',
            str(source),
        ],
    )
    assert result.exit_code != 0
    assert 'distinct from each other and inputs' in result.output
    assert source.read_bytes() == before
    assert not output.exists()


def test_browser_assets_are_included_in_package_data():
    root = Path(__file__).parents[1]
    config = (root / 'pyproject.toml').read_text()
    assets = root / 'src' / 'nomad_plugins' / 'review_assets'
    for suffix in ('html', 'js', 'css'):
        pattern = f'review_assets/*.{suffix}'
        assert f'"{pattern}"' in config
        assert list(assets.glob(f'*.{suffix}'))


def test_workflows_offer_html_without_replacing_core_reports():
    root = Path(__file__).parents[1]
    for name in ('actions.yml', 'plugin-catalogue-refresh.yml'):
        workflow = (root / '.github' / 'workflows' / name).read_text()
        assert '--html-output' in workflow
        assert 'index.html' in workflow
        assert '--csv-output' in workflow
        assert 'report.csv' in workflow
        assert 'report.md' in workflow


@pytest.mark.skipif(
    shutil.which('node') is None, reason='Node is needed for browser checks'
)
def test_browser_report():
    result = subprocess.run(
        [
            'node',
            '--test',
            str(Path(__file__).with_name('review_core.test.cjs')),
            str(Path(__file__).with_name('review_ui.test.cjs')),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
