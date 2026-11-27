/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · ${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Exchanges:</b> ${s.exchangeCount}</span>
          <span class="chip"><b>Queues:</b> ${s.queueCount}</span>
          <span class="chip"><b>Bindings:</b> ${s.bindingCount}</span>
          <span class="chip"><b>Users/Config:</b> ${s.userConfigCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by exchange, queue, routing key, directive, rule..." />
          <select id="kindFilter">
            <option value="">All items</option>
            <option value="exchange">Exchanges</option>
            <option value="queue">Queues</option>
            <option value="binding">Bindings</option>
            <option value="user">Users</option>
            <option value="vhost">Vhosts</option>
            <option value="directive">Directives</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Topology (${s.rowCount})</button>
          <button class="tab" data-tab="entities" type="button">Exchanges &amp; Queues (${(s.entityItems || []).length})</button>
          <button class="tab" data-tab="bindings" type="button">Bindings (${s.bindingCount})</button>
          <button class="tab" data-tab="users" type="button">Users &amp; Config (${s.userConfigCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select an exchange, queue, binding or directive to inspect its routing and security findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function bindRowClicks(left) {
    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'entities') {
      pager.style.display = 'none';
      const rows = (s.entityItems || []).map((e) => `<tr>
        <td><code>${esc(e.entityType)}</code></td>
        <td><strong><code>${esc(e.name)}</code></strong></td>
        <td><code>${esc(e.vhost)}</code></td>
        <td><code>${esc(e.detail)}</code></td>
        <td><code>${esc(e.dlx)}</code></td>
        <td><code>${esc(e.ttl)}</code></td>
        <td class="num">${e.findingCount}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Type</th><th>Name</th><th>Vhost</th><th>Mode</th><th>DLX</th><th>TTL / Limit</th><th class="num">Findings</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="7" class="muted">No exchanges or queues parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'bindings') {
      pager.style.display = 'none';
      const rows = (s.bindingItems || []).map((b) => `<tr>
        <td><code>${esc(b.vhost)}</code></td>
        <td><strong><code>${esc(b.source)}</code></strong></td>
        <td><code>${esc(b.destination)}</code></td>
        <td><code>${esc(b.destinationType)}</code></td>
        <td><code>${esc(b.routingKey)}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Vhost</th><th>Source Exchange</th><th>Destination</th><th>Dest Type</th><th>Routing Key</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No bindings parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'users') {
      pager.style.display = 'none';
      const rows = (s.userConfigItems || []).map((u) => `<tr>
        <td class="num">${u.line}</td>
        <td><strong><code>${esc(u.name)}</code></strong></td>
        <td><code>${esc(u.scope)}</code></td>
        <td><code>${esc(u.kind)}</code></td>
        <td class="${u.status === 'error' ? 'bad' : (u.status === 'warning' ? 'warn-text' : 'ok')}"><code>${esc(u.status)}</code></td>
        <td><code>${esc(u.value)}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Name / Key</th><th>Scope</th><th>Kind</th><th>Status</th><th>Value</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6" class="muted">No users or directives parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : 'warn-text'}"><strong>${esc(f.severity.toUpperCase())}</strong></td>
        <td>${esc(f.category)}</td>
        <td><code>${esc(f.rule)}</code></td>
        <td class="num">${f.line}</td>
        <td><code>${esc(f.target)}</code></td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th class="num">Line</th><th>Target</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">No security or topology findings.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const badge = r.badge ? `<span class="badge-muted">${esc(r.badge)}</span>` : '';
      const statusCls = r.errorCount > 0 ? 'bad' : (r.warningCount > 0 ? 'warn-text' : 'ok');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="${statusCls}"><strong><code>${esc(r.name)}</code></strong>${badge}</td>
        <td><code>${esc(r.scope)}</code></td>
        <td><code>${esc(r.value)}</code></td>
        <td><code>${esc(r.security)}</code></td>
        <td>${esc(r.risk)}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th>Item</th><th>Vhost / Section</th><th>Details</th><th>Mode</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="5" class="muted">No matching items.</td></tr>'}</tbody>
    </table>`;
    bindRowClicks(left);

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} items)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No item selected.</p>';
      return;
    }
    const attrRows = (d.attrs || []).map((a) => `<tr><td><strong>${esc(a.key)}</strong></td><td><code>${esc(a.value)}</code></td></tr>`).join('');
    const findHtml = (d.findings && d.findings.length)
      ? '<div class="attr-head"><strong>Hygiene Findings</strong></div>' + d.findings.map((f) => `<div class="error" style="margin:4px 0;padding:6px 10px;"><strong>${esc(f.rule)}</strong>: ${esc(f.message)}</div>`).join('')
      : '';
    const rawHtml = d.raw ? `<div class="attr-head"><strong>Source</strong></div><pre class="trace">${esc(d.raw)}</pre>` : '';

    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.name)}</strong><span>${esc(d.badge || '')}</span></div>
      <table class="splits"><thead><tr><th>Property</th><th>Value</th></tr></thead><tbody>${attrRows}</tbody></table>
      ${findHtml}${rawHtml}
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}:</strong> ${esc(m.error)}</div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      state.page = 0;
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
      return;
    }
    if (m.type === 'page') {
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderPane();
      return;
    }
    if (m.type === 'detail') {
      renderDetail(m.detail);
      return;
    }
    if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  vscode.postMessage({ type: 'ready' });
}());
