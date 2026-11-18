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


def test_reports_are_bound_to_the_candidate_and_baseline_not_browser_state():
    refresh = (WORKFLOWS / 'plugin-catalogue-refresh.yml').read_text()
    ci = (WORKFLOWS / 'actions.yml').read_text()
    assert 'crawl --audit-searches' in refresh
    assert 'body-path: outputs/catalogue-refresh/pr-body.md' in refresh
    assert 'name: plugin-catalogue-pr-review' in refresh
    assert '--baseline-commit "$(git rev-parse HEAD)"' in refresh
    assert 'validate --input outputs/catalogue-refresh/plugin-catalogue.json' in refresh
    assert 'fetch-depth: 0' in ci
    assert 'github.event.pull_request.base.sha' in ci
    assert 'refs/remotes/origin/$BASE_REF' in ci
    assert 'The PR base advanced.' in ci
    assert 'git show "${BASE_SHA}:plugin-catalogue.json"' in ci
    assert '--baseline-commit "$BASE_SHA"' in ci
    assert 'name: catalogue-pr-review' in ci
    for workflow in (refresh, ci):
        assert '--csv-output' in workflow
        assert 'report.csv' in workflow
        assert '--reference' in workflow
        assert '--previous' not in workflow
        assert '--audit-findings' not in workflow
