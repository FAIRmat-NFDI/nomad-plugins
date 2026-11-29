const {test} = require('node:test');
const assert = require('node:assert/strict');
const core = require('../src/nomad_plugins/review_assets/core.js');

function record(overrides = {}) {
  return {
    id: 'github.com/example/parser', current: {description: 'Parser metadata'}, reference: null,
    changes: [{field: 'status.archived', before: true, after: false, category: 'material'}],
    row: {
      Name: 'Parser', 'Stable ID': 'github.com/example/parser',
      'Repository URL': 'https://github.com/example/parser',
      Visibility: 'Visible', 'Current kind': 'plugin', 'Review group': 'Changed metadata',
      'Change status': 'Changed', 'Audit flags': 'Archived status changed',
      ...overrides
    }
  };
}

test('filters can find hidden additions and absent records independently of grouping', () => {
  const hidden = record({Visibility: 'Hidden', 'Review group': 'Hidden plugin', 'Change status': 'Added'});
  const absent = record({Visibility: 'Absent', 'Change status': 'Absent', 'Current kind': '', 'Original kind': 'plugin'});
  assert.equal(core.filterRecords([hidden, absent], {visibility: 'Hidden', change: 'Added'}).length, 1);
  assert.equal(core.filterRecords([hidden, absent], {attention: true}).length, 2);
  assert.equal(core.filterRecords([hidden], {search: 'parser metadata'}).length, 1);
  assert.equal(core.filterRecords([hidden], {kind: 'official_software'}).length, 0);
  assert.equal(core.filterRecords([absent], {visibility: 'Absent', kind: 'plugin'}).length, 1);
});

test('telemetry alone is not a material review cue', () => {
  const telemetry = record({'Change status': 'Telemetry only', 'Audit flags': ''});
  assert.equal(core.needsAttention(telemetry), false);
  assert.equal(core.filterRecords([telemetry], {attention: true}).length, 0);
  assert.equal(core.filterRecords([telemetry]).length, 1);
});

test('links reject executable and relative URLs and escape labels', () => {
  assert.equal(core.link('javascript:alert(1)', 'bad'), '');
  assert.equal(core.link('//example.com', 'bad'), '');
  const html = core.link('https://example.com?q="x"', '<script>');
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(html.includes('noopener noreferrer'));
  assert.ok(!html.includes('<script>'));
});

test('record and before/after rendering escapes all repository text', () => {
  const item = record({Name: '<img src=x onerror=alert(1)>', 'Audit flags': '</td><script>bad</script>'});
  item.current.description = '</pre><script>bad</script>';
  item.changes[0].after = '<script>bad</script>';
  const html = core.renderRow(item) + core.renderDetails(item);
  assert.ok(!html.includes('<img'));
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('Reference record'));
  assert.ok(html.includes('Candidate record'));
  assert.ok(html.includes('status.archived'));
});

module.exports = {record};
