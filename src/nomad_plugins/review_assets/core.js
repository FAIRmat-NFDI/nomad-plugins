(function (root) {
  'use strict';

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, character => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[character]);
  }

  function link(url, label) {
    try {
      const parsed = new URL(url);
      if (!['http:', 'https:'].includes(parsed.protocol)) return '';
      return `<a href="${escapeHtml(parsed.href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`;
    } catch {
      return '';
    }
  }

  function links(row) {
    return [['Repository URL', 'Repository'], ['pyproject.toml URL', 'pyproject.toml'],
      ['Documentation URL', 'Documentation'], ['PyPI URL', 'PyPI'],
      ['Original repository URL', 'Reference repository']]
      .map(([key, label]) => link(row[key], label)).filter(Boolean).join(' ');
  }

  function needsAttention(record) {
    return ['Added', 'Absent', 'Moved', 'Changed'].includes(record.row['Change status']) ||
      Boolean(record.row['Audit flags']);
  }

  function filterRecords(records, filters = {}) {
    const query = (filters.search || '').trim().toLowerCase();
    return records.filter(record => {
      const row = record.row;
      if (filters.group && row['Review group'] !== filters.group) return false;
      if (filters.visibility && row.Visibility !== filters.visibility) return false;
      if (filters.kind && (row['Current kind'] || row['Original kind']) !== filters.kind) return false;
      if (filters.change && row['Change status'] !== filters.change) return false;
      if (filters.attention && !needsAttention(record)) return false;
      return !query || JSON.stringify(record).toLowerCase().includes(query);
    });
  }

  function renderRow(record) {
    const row = record.row;
    const badges = [row.Visibility, row['Current kind'] || row['Original kind']]
      .filter(Boolean).map(value => `<span class="badge">${escapeHtml(value)}</span>`).join('');
    return `<tr>
      <td><button class="project" data-id="${escapeHtml(record.id)}">${escapeHtml(row.Name)}</button>
        <p class="small">${escapeHtml(row['Stable ID'])}</p><div class="links">${links(row)}</div></td>
      <td>${badges}<p>${escapeHtml(row['Visibility reason'])}</p>
        <p class="small">${escapeHtml(row['Current plugin types'])}</p></td>
      <td><strong>${escapeHtml(row['Change status'])}</strong><p>${escapeHtml(row['Review group'])}</p>
        <p class="small">${escapeHtml(row['Material changes'])}</p>
        ${row['Telemetry changes'] ? `<p class="small">Telemetry: ${escapeHtml(row['Telemetry changes'])}</p>` : ''}</td>
      <td><p class="flag">${escapeHtml(row['Audit flags'])}</p><p>${escapeHtml(row.Warnings)}</p></td>
    </tr>`;
  }

  function formatValue(value) {
    return value === null || value === undefined ? '—' : JSON.stringify(value, null, 2);
  }

  function changeTable(changes, category) {
    const rows = changes.filter(change => change.category === category).map(change => `<tr>
      <td>${escapeHtml(change.field)}</td>
      <td><pre>${escapeHtml(formatValue(change.before))}</pre></td>
      <td><pre>${escapeHtml(formatValue(change.after))}</pre></td>
    </tr>`).join('');
    return rows ? `<div class="table-wrap"><table class="changes"><thead><tr>
      <th>Field</th><th>Reference</th><th>Candidate</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p>None.</p>';
  }

  function renderDetails(record) {
    const row = record.row;
    const context = ['Change status', 'Visibility reason', 'Original stable ID', 'Move basis', 'Audit flags']
      .filter(key => row[key]).map(key => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(row[key])}</dd>`).join('');
    return `<div class="links">${links(row)}</div><dl>${context}</dl>
      <h3>Material changes</h3>${changeTable(record.changes, 'material')}
      <details><summary>Routine telemetry changes</summary>${changeTable(record.changes, 'telemetry')}</details>
      <div class="comparison">
        <section><h3>Reference record</h3><pre>${escapeHtml(formatValue(record.reference))}</pre></section>
        <section><h3>Candidate record</h3><pre>${escapeHtml(formatValue(record.current))}</pre></section>
      </div>`;
  }

  const api = {escapeHtml, link, filterRecords, needsAttention, renderRow, renderDetails};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.CatalogueReview = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
