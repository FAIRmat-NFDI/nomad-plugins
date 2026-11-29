# Reviewing catalogue updates

Review and approve catalogue changes in the GitHub update PR. The comparison
reports provide evidence; they do not change curation or record separate
approvals. Comparisons and classifications are deterministic
and require no AI. They do not prove that a project is usable or independently
maintained.

## Review an automated update

The monthly/manual workflow opens or updates a catalogue-only PR. Its body
summarizes additions, absences, material changes, and telemetry-only updates.
Download `plugin-catalogue-pr-review` from the linked Actions run for the full
Markdown report and complete CSV comparison. The crawl run's `plugin-catalogue`
artifact also contains the validated candidate and per-query diagnostics.
The review artifacts also offer an optional offline `index.html` view; the
Markdown/CSV reports are sufficient to review the update without using it.

Approve the pending CI workflows using **Approve workflows to run** in the PR.
CI validates the merge result and publishes a `catalogue-pr-review` artifact
comparing it with the PR base. Check the baseline commit and candidate timestamp
in each report. If the base advances, run a new refresh or update the PR branch
to trigger fresh checks, and inspect the new comparison before merging. Rerunning
an old workflow uses its original event commit; it does not update the checkout.

Investigate added or missing projects, material metadata changes, warnings,
visibility changes, and suspicious links. The Markdown report shows material
before/after values and links to source metadata. CSV includes every current
or reference ID, including hidden and unchanged records, with handling reasons
and complete reference/candidate records. Routine telemetry changes are listed
separately. Source links open live pages; reports do not update automatically.

Record findings and decisions in PR comments or review. Apply confirmed fixes
through tested configuration or policy changes and regenerate when needed.
Unchanged records do not need individual approval on every refresh. Merging
does not certify the quality of every catalogue entry.

## Audit a proposed catalogue refresh

For crawler changes, first run the offline checks:

```sh
uv run ruff format --check .
uv run ruff check .
uv run pytest
```

If changing activity retrieval, also run the bounded live check with
`GITHUB_TOKEN` set: `uv run python scripts/check_repository_activity.py`.
Resolve authentication, HTTP, GraphQL, or malformed-response failures before
a full crawl. Do not record credentials in reports.

Generate a candidate without replacing the committed baseline:

```sh
mkdir -p outputs/catalogue-review-local
uv run plugin-catalogue crawl --audit-searches \
  --output outputs/catalogue-review-local/candidate.json \
  > outputs/catalogue-review-local/crawl.log 2>&1 && \
uv run plugin-catalogue validate \
  --input outputs/catalogue-review-local/candidate.json
```

Only continue after both commands succeed. A failed crawl preserves an existing
output, so file existence alone is not evidence of success. Read the diagnostics
for capped queries, excluded/skipped candidates, warnings, and final counts.
Contract validation does not establish discovery completeness or plugin quality.

Generate both report formats from the same comparison:

```sh
uv run plugin-catalogue review \
  --input outputs/catalogue-review-local/candidate.json \
  --reference plugin-catalogue.json \
  --baseline-commit "$(git rev-parse HEAD)" \
  --output outputs/catalogue-review-local/report.md \
  --csv-output outputs/catalogue-review-local/report.csv
```

Use a clean committed baseline when recording its Git commit. Without
`--reference`, the command can inspect current records but cannot identify
additions, absences, or changes. `.csv` output is available for a flat table.
Report generation does not contact GitHub or modify either snapshot.

Material changes cover identity, source metadata, classification, capabilities,
links, warnings, visibility, and archive/fork status. Stars, last-push times,
activity, and deployment flags are shown separately as telemetry. For a full
activity crawl, also check coverage and consistency across projects sharing
one repository; optional historical fields mean schema validation alone does
not require activity on every record.

Verify suspected moves through redirects or repository IDs. Matching names or
commit counts are not sufficient; a public 404 does not distinguish deletion
from a private repository. Explicit one-to-one move mappings can combine a
reference-only and candidate-only ID using `--moves path.json`:

```json
{"moves": [{"originalId": "github.com/example/old", "currentId": "github.com/example/new", "basis": "Verified repository redirect"}]}
```

This only affects the comparison, not catalogue IDs or discovery. Unverified
matches remain separate records. No live redirect checks occur during reporting.

After accounting for material differences, copy the candidate unchanged into
`plugin-catalogue.json`, validate again, and propose the update in GitHub.
Describe the run, checks, search limitations, explained absences/moves, and
remaining uncertainty in the PR. Do not hand-edit generated records.

## Optional browser view

Add `--html-output` to generate an offline inspection page alongside the
Markdown/CSV reports:

```sh
uv run plugin-catalogue review \
  --input outputs/catalogue-review-local/candidate.json \
  --reference plugin-catalogue.json \
  --baseline-commit "$(git rev-parse HEAD)" \
  --output outputs/catalogue-review-local/report.md \
  --csv-output outputs/catalogue-review-local/report.csv \
  --html-output outputs/catalogue-review-local/index.html
```

Open `index.html` locally. No server, account, or network connection is needed
to inspect its embedded data. Search and filter by change, group, visibility,
or project kind; click a project name for before/after records and source links.
**Show all records** includes hidden and unchanged records. Links open live
pages, but the embedded snapshots do not update automatically.

This view is optional and read-only: no verdicts, approval state, or curation
changes are stored in the browser. Record findings and approval in GitHub.

## Actions after a finding

| Finding | Action |
| --- | --- |
| Missing valid project | Add a `manualProjectSeeds` entry with repository and optional nested path. It must pass metadata/NOMAD-signal validation and normal visibility rules. |
| Unwanted search candidate | Add its stable ID to `excludeCandidates`. A root exclusion covers nested search candidates, but not explicit official rows. |
| Bad documentation/PyPI link | Use the corresponding URL suppression list, or fix link derivation with a regression test. |
| Wrong classification/visibility | Verify upstream declarations, then fix the rule with tests. There is no general per-project visibility override. |
| Archived or forked project | Retain the record but hide it according to repository status. |
| Apparent copy of another repository | Investigate upstream identity; do not merge or exclude solely because names, links, or commit counts match. |

See [curation fields](how_to/use_this_plugin.md#curate-entries-and-check-availability) and
[classification and visibility](explanation/explanation.md). Exclusions remove
candidates before export, so their evidence is in discovery diagnostics rather
than the snapshot comparison. Hidden records remain inspectable with reasons.

## Generated files and audit records

Keep local candidates, logs, reports, and optional move mappings under the
ignored `outputs/` directory. They are disposable evidence, not curation inputs
or a review archive. GitHub holds PR discussion and approval; Git holds accepted
catalogue versions, configuration, code, tests, and schema.

Record run-specific validation results, explained differences, and remaining
uncertainty in the update PR description or comments. Keep raw logs and
generated comparisons local or in Actions artifacts, not as dated reports
in the documentation.
