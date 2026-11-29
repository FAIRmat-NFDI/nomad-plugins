(function () {
  'use strict';
  const core = globalThis.CatalogueReview;
  const element = id => document.getElementById(id);
  const data = JSON.parse(element('review-data').textContent);
  const pageSize = 100;
  let page = 0;

  function addOptions(id, values) {
    element(id).insertAdjacentHTML('beforeend', [...new Set(values)].filter(Boolean).sort()
      .map(value => `<option>${core.escapeHtml(value)}</option>`).join(''));
  }

  function filters() {
    return {
      search: element('search').value,
      change: element('change-filter').value,
      group: element('group-filter').value,
      visibility: element('visibility-filter').value,
      kind: element('kind-filter').value,
      attention: element('attention').checked
    };
  }

  function render() {
    const records = core.filterRecords(data.records, filters());
    const pageCount = Math.max(1, Math.ceil(records.length / pageSize));
    page = Math.min(page, pageCount - 1);
    element('records').innerHTML = records.slice(page * pageSize, (page + 1) * pageSize)
      .map(core.renderRow).join('') || '<tr><td colspan="4">No matching records.</td></tr>';
    element('record-count').textContent = `${records.length} of ${data.records.length} records`;
    element('page-count').textContent = `${page + 1} / ${pageCount}`;
    element('previous').disabled = page === 0;
    element('next').disabled = page + 1 === pageCount;
  }

  element('provenance').textContent = [
    `Baseline: ${data.baselineCommit || (data.hasReference ? 'supplied reference' : 'none supplied')}`,
    `Candidate: ${data.candidateUpdatedAt || 'collection time not recorded'}`,
    `Schema: ${data.schemaVersion}`
  ].join(' · ');
  element('summary').innerHTML = Object.entries(data.summary).sort()
    .map(([status, count]) => `<span><strong>${count}</strong> ${core.escapeHtml(status)}</span>`).join('');
  element('group-guide').innerHTML = `<dl>${data.groups.map(group =>
    `<dt>${core.escapeHtml(group.name)}</dt><dd>${core.escapeHtml(group.description)}</dd>`).join('')}</dl>`;
  addOptions('change-filter', data.records.map(record => record.row['Change status']));
  addOptions('group-filter', data.records.map(record => record.row['Review group']));
  addOptions('kind-filter', data.records.map(record => record.row['Current kind'] || record.row['Original kind']));
  element('attention').checked = data.hasReference;

  for (const id of ['search', 'change-filter', 'group-filter', 'visibility-filter', 'kind-filter', 'attention']) {
    element(id).addEventListener(id === 'search' ? 'input' : 'change', () => {
      page = 0;
      render();
    });
  }
  element('reset').addEventListener('click', () => {
    for (const id of ['search', 'change-filter', 'group-filter', 'visibility-filter', 'kind-filter']) {
      element(id).value = '';
    }
    element('attention').checked = false;
    page = 0;
    render();
  });
  element('previous').addEventListener('click', () => { page--; render(); });
  element('next').addEventListener('click', () => { page++; render(); });
  element('records').addEventListener('click', event => {
    const button = event.target.closest('button[data-id]');
    if (!button) return;
    const record = data.records.find(item => item.id === button.dataset.id);
    if (!record) return;
    element('detail-title').textContent = record.row['Stable ID'];
    element('detail-body').innerHTML = core.renderDetails(record);
    element('detail').showModal();
  });
  element('close').addEventListener('click', () => element('detail').close());
  render();
})();
