const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const core = require('../src/nomad_plugins/review_assets/core.js');

test('the UI filters, opens evidence and resets without browser storage', () => {
  const record = {
    id: 'github.com/example/parser', changes: [], current: null, reference: null,
    row: {Name: 'Parser', 'Stable ID': 'github.com/example/parser', Visibility: 'Hidden',
      'Change status': 'Added', 'Review group': 'Hidden plugin', 'Current kind': 'plugin'}
  };
  const payload = {baselineCommit: 'abc1234', hasReference: true, schemaVersion: '2.3.0',
    records: [record], summary: {Added: 1}, groups: []};
  const elements = new Map();
  const getElement = id => {
    if (!elements.has(id)) elements.set(id, {
      value: '', checked: false, innerHTML: '', textContent: '', listeners: {},
      addEventListener(event, callback) { this.listeners[event] = callback; },
      insertAdjacentHTML(_, html) { this.innerHTML += html; },
      showModal() { this.open = true; }, close() { this.open = false; }
    });
    return elements.get(id);
  };
  getElement('review-data').textContent = JSON.stringify(payload);
  const context = {CatalogueReview: core, document: {getElementById: getElement}};
  Object.defineProperty(context, 'localStorage', {get() { throw new Error('No storage allowed'); }});
  const source = fs.readFileSync(path.join(__dirname, '../src/nomad_plugins/review_assets/ui.js'), 'utf8');
  vm.runInNewContext(source, context);
  assert.equal(getElement('record-count').textContent, '1 of 1 records');
  assert.ok(getElement('provenance').textContent.includes('abc1234'));
  getElement('search').value = 'missing';
  getElement('search').listeners.input();
  assert.equal(getElement('record-count').textContent, '0 of 1 records');
  getElement('reset').listeners.click();
  assert.equal(getElement('record-count').textContent, '1 of 1 records');
  getElement('records').listeners.click({target: {closest: () => ({dataset: {id: record.id}})}});
  assert.equal(getElement('detail').open, true);
  assert.ok(getElement('detail-body').innerHTML.includes('Candidate record'));
  getElement('close').listeners.click();
  assert.equal(getElement('detail').open, false);
});
