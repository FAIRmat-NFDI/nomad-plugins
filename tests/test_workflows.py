from pathlib import Path

WORKFLOWS = Path(__file__).parents[1] / '.github' / 'workflows'


def test_ci_checks_pull_requests_and_can_be_rerun_manually():
    workflow = (WORKFLOWS / 'actions.yml').read_text()
    assert '  push:' in workflow
    assert '  pull_request:\n    types: [opened, synchronize, reopened]' in workflow
    assert '  workflow_dispatch:' in workflow
    assert 'pull_request_target' not in workflow
    assert 'permissions:\n  contents: read' in workflow
    assert 'coverage run -m pytest' in workflow
    assert 'ruff check .' in workflow
    assert 'ruff format --check .' in workflow


def test_refresh_keeps_read_token_separate_from_pr_writes():
    workflow = (WORKFLOWS / 'plugin-catalogue-refresh.yml').read_text()
    crawl, update = workflow.split('  update-catalogue-pr:', 1)
    assert "cron: '0 0 1 * *'" in crawl
    assert '  workflow_dispatch:' in crawl
    assert 'PLUGIN_CATALOGUE_GITHUB_TOKEN' in crawl
    assert 'contents: write' not in crawl
    assert 'pull-requests: write' not in crawl
    assert 'PLUGIN_CATALOGUE_GITHUB_TOKEN' not in update
    assert "if: github.ref == 'refs/heads/main'" in update
    assert 'contents: write' in update
    assert 'pull-requests: write' in update
    assert 'add-paths: plugin-catalogue.json' in update
