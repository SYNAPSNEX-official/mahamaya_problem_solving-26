/**
 * Mahamaya Shield — Digital Threat Investigation PoC frontend
 * Connects to the Flask backend API (see docs/API.md).
 * Rule-based indicators for human review only — not proof of wrongdoing.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const MODULE_LABELS = {
    cyberbullying: 'Cyberbullying',
    scam: 'Scam detection',
    combined: 'Combined'
  };

  const PATTERN_LABELS = {
    repeated_targeting: 'Repeated cyberbullying pattern',
    repeated_suspicious_pair: 'Repeated suspicious messages',
    possible_campaign: 'Possible scam campaign lead'
  };

  const VIEW_META = {
    overview: { title: 'Overview', subtitle: 'Summary metrics for the selected dataset and module.', root: 'overviewContent' },
    events: { title: 'Event Explorer', subtitle: 'Search and filter message-level indicators. Click a row to see reasons, matched terms and score components.', root: 'eventsTableWrap' },
    behaviour: { title: 'Behaviour Investigation', subtitle: 'Account and target activity, repeated interaction patterns and isolated observations.', root: 'behaviourContent' },
    timeline: { title: 'Incident Timeline', subtitle: 'Daily event activity, showing flagged versus unflagged messages.', root: 'timelineContent' },
    network: { title: 'Network View', subtitle: 'Interaction map of observed sender-to-target messages — not proof of ownership or coordination.', root: 'networkContent' },
    campaigns: { title: 'Scam Campaigns', subtitle: 'Shared domains, repeated message templates and possible campaign clusters for human review.', root: 'campaignsContent' },
    evidence: { title: 'Evidence Summary', subtitle: 'Every finding is traceable to supporting event IDs, with uncertainty and alternative explanations.', root: 'evidenceContent' }
  };

  const state = {
    apiBase: 'http://127.0.0.1:5000/api',
    datasets: [],
    datasetId: 'synthetic',
    module: 'combined',
    analysis: null,
    cache: new Map(),
    currentView: 'overview',
    loadSeq: 0,
    loadError: null,
    eventsLoadedKey: null,
    eventsLoading: false,
    eventsItems: [],
    eventsMeta: { page: 1, pageSize: 25, total: 0, totalPages: 1 },
    expandedEvents: new Set(),
    eventFilters: { q: '', risk_level: '', flag: '', account_id: '', target_id: '', page: 1, page_size: 25 }
  };

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------
  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[c]);
  }

  function truncate(text, max) {
    const str = String(text == null ? '' : text);
    return str.length > max ? str.slice(0, max - 1).trimEnd() + '…' : str;
  }

  function formatTimestamp(ts) {
    if (!ts) return '—';
    return String(ts).replace('T', ' ').slice(0, 16) + ' UTC';
  }

  function riskLabel(level, short) {
    switch (level) {
      case 'high': return short ? 'High' : 'High priority';
      case 'medium': return short ? 'Medium' : 'Medium priority';
      case 'low': return short ? 'Low' : 'Low priority';
      default: return short ? 'None' : 'Not flagged';
    }
  }

  function riskBadge(level, short) {
    const lv = ['low', 'medium', 'high'].includes(level) ? level : 'none';
    return `<span class="badge badge-${lv}">${esc(riskLabel(lv, short))}</span>`;
  }

  function categoryBadge(category) {
    if (category === 'cyberbullying') return '<span class="badge badge-cyber">Cyberbullying</span>';
    if (category === 'scam') return '<span class="badge badge-scam">Scam</span>';
    return `<span class="badge badge-neutral">${esc(category || 'combined')}</span>`;
  }

  function chips(values, cls) {
    if (!values || !values.length) return '<span class="muted small">None</span>';
    return `<div class="chip-row">${values.map((v) => `<span class="chip ${cls || ''}">${esc(v)}</span>`).join('')}</div>`;
  }

  function eventChips(eventIds) {
    return chips(eventIds, 'chip-event');
  }

  function loadingHtml(label) {
    return `<div class="panel loading-panel"><div class="spinner" aria-hidden="true"></div><p>${esc(label || 'Loading analysis…')}</p></div>`;
  }

  function errorHtml(message) {
    return `<div class="global-alert" role="alert"><strong>Could not load data.</strong> ${esc(message)}</div>`;
  }

  function currentDataset() {
    return state.datasets.find((item) => item.id === state.datasetId) || null;
  }

  function analysisKey() {
    return state.datasetId + '|' + state.module;
  }

  function showToast(message) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4 12 14.01l-3-3"/></svg><span></span>';
    el.querySelector('span').textContent = message;
    $('toastWrap').appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  function showGlobalError(message) {
    $('globalAlertText').textContent = message;
    $('globalAlert').hidden = false;
  }

  function hideGlobalError() {
    $('globalAlert').hidden = true;
    $('globalAlertText').textContent = '';
  }

  function setApiStatus(status, detail) {
    const el = $('apiStatus');
    el.className = 'status-pill is-' + status;
    if (status === 'online') el.textContent = 'API online' + (detail ? ' · v' + detail : '');
    else if (status === 'offline') el.textContent = 'API offline';
    else el.textContent = 'Connecting…';
  }

  function updateContextChip() {
    const ds = currentDataset();
    const name = ds ? (ds.source === 'builtin' ? 'Built-in synthetic' : ds.name) : state.datasetId;
    $('contextChip').textContent = truncate(name, 34) + ' · ' + MODULE_LABELS[state.module];
  }

  // ---------------------------------------------------------------------
  // API layer
  // ---------------------------------------------------------------------
  async function detectApiBase() {
    const params = new URLSearchParams(window.location.search);
    const override = params.get('api') || window.MAHAMAYA_API_BASE;
    if (override) return String(override).replace(/\/+$/, '');
    if (window.location.protocol === 'http:' || window.location.protocol === 'https:') {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1500);
        const res = await fetch(window.location.origin + '/api/health', { signal: controller.signal, cache: 'no-store' });
        clearTimeout(timer);
        if (res.ok) return window.location.origin + '/api';
      } catch (err) { /* fall through to localhost fallback */ }
    }
    return 'http://127.0.0.1:5000/api';
  }

  async function api(path, options) {
    const res = await fetch(state.apiBase + path, options);
    let body = null;
    try { body = await res.json(); } catch (err) { body = null; }
    if (!res.ok) {
      const err = (body && body.error) || {};
      const error = new Error(err.message || ('Request failed with HTTP ' + res.status));
      error.status = res.status;
      error.code = err.code || 'HTTP_' + res.status;
      error.details = err.details || [];
      throw error;
    }
    return body;
  }

  // ---------------------------------------------------------------------
  // Datasets
  // ---------------------------------------------------------------------
  async function loadDatasets(initial) {
    const result = await api('/datasets');
    state.datasets = result.datasets || [];
    if (!state.datasets.some((item) => item.id === state.datasetId)) {
      state.datasetId = 'synthetic';
    }
    renderDatasetSelect();
    if (initial) await loadAnalysis();
  }

  function renderDatasetSelect() {
    const select = $('datasetSelect');
    select.innerHTML = state.datasets.map((ds) => {
      const prefix = ds.source === 'builtin' ? '' : 'Uploaded: ';
      return `<option value="${esc(ds.id)}">${esc(prefix + ds.name)} (${ds.row_count})</option>`;
    }).join('');
    select.value = state.datasetId;
    const ds = currentDataset();
    $('deleteDatasetBtn').hidden = !(ds && ds.source === 'upload');
    updateContextChip();
  }

  async function handleUpload() {
    const input = $('csvFile');
    const feedback = $('uploadFeedback');
    const file = input.files && input.files[0];
    if (!file) {
      feedback.className = 'upload-feedback is-error';
      feedback.textContent = 'Choose a .csv file first.';
      return;
    }
    const button = $('uploadBtn');
    button.disabled = true;
    button.textContent = 'Uploading…';
    feedback.className = 'upload-feedback';
    feedback.textContent = 'Validating and analysing CSV…';
    try {
      const form = new FormData();
      form.append('file', file);
      const result = await api('/datasets', { method: 'POST', body: form });
      const v = result.validation || {};
      const lines = [];
      lines.push(`Imported ${v.rows_accepted || 0} of ${v.rows_received || 0} row(s).`);
      if (v.rows_rejected) lines.push(`${v.rows_rejected} row(s) rejected.`);
      (v.rejected_rows || []).slice(0, 3).forEach((row) => lines.push(`Row ${row.row}: ${row.reason}`));
      (v.warnings || []).forEach((warning) => lines.push(warning));
      feedback.className = 'upload-feedback is-success';
      feedback.innerHTML = lines.map((line) => `<div>${esc(line)}</div>`).join('');

      state.datasetId = result.dataset.id;
      input.value = '';
      $('uploadFileName').textContent = 'Required: event_id, account_id, target_id, timestamp, message';
      hideGlobalError();
      await loadDatasets(false);
      resetEventsState();
      state.loadError = null;
      await loadAnalysis();
      showToast('Dataset uploaded — analysing ' + result.dataset.row_count + ' event(s).');
    } catch (err) {
      feedback.className = 'upload-feedback is-error';
      const details = (err.details || []).map((d) => {
        if (d && typeof d === 'object') {
          if (d.reason) return `Row ${d.row}: ${d.reason}`;
          if (Array.isArray(d.missing_columns)) return 'Missing required: ' + d.missing_columns.join(', ');
          return JSON.stringify(d);
        }
        return String(d);
      });
      feedback.innerHTML = `<div>${esc(err.code + ': ' + err.message)}</div>` +
        details.slice(0, 4).map((line) => `<div>${esc(line)}</div>`).join('');
    } finally {
      button.disabled = false;
      button.textContent = 'Upload & analyse';
    }
  }

  async function handleDeleteDataset() {
    const ds = currentDataset();
    if (!ds || ds.source !== 'upload') return;
    if (!window.confirm(`Delete uploaded dataset "${ds.name}"? This clears its cached analysis.`)) return;
    try {
      await api('/datasets/' + encodeURIComponent(ds.id), { method: 'DELETE' });
      state.cache.clear();
      state.datasetId = 'synthetic';
      resetEventsState();
      await loadDatasets(false);
      await loadAnalysis();
      showToast('Uploaded dataset deleted.');
    } catch (err) {
      showToast('Could not delete dataset: ' + err.message);
    }
  }

  // ---------------------------------------------------------------------
  // Analysis loading + view routing
  // ---------------------------------------------------------------------
  async function loadAnalysis() {
    const key = analysisKey();
    const seq = ++state.loadSeq;
    state.loadError = null;
    state.analysis = null;
    state.expandedEvents.clear();
    hideGlobalError();
    updateContextChip();

    if (state.cache.has(key)) {
      state.analysis = state.cache.get(key);
      renderCurrentView();
      return;
    }
    renderCurrentView(true);
    try {
      const params = new URLSearchParams({ dataset_id: state.datasetId, module: state.module });
      const data = await api('/analysis/full?' + params.toString());
      if (seq !== state.loadSeq) return;
      state.cache.set(key, data);
      state.analysis = data;
    } catch (err) {
      if (seq !== state.loadSeq) return;
      state.loadError = err.message || 'Unknown error';
      showGlobalError('Backend request failed (' + (err.code || err.status || 'error') + '): ' + state.loadError);
    }
    renderCurrentView();
  }

  function setView(view) {
    if (!VIEW_META[view]) return;
    state.currentView = view;
    document.querySelectorAll('.view').forEach((el) => {
      el.classList.toggle('active', el.id === 'view-' + view);
    });
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === view);
    });
    $('pageTitle').textContent = VIEW_META[view].title;
    $('pageSubtitle').textContent = VIEW_META[view].subtitle;
    renderCurrentView();
    closeSidebar();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function renderCurrentView(forceLoading) {
    const view = state.currentView;
    if (!state.analysis) {
      if (view === 'events') {
        $('eventsTableWrap').innerHTML = state.loadError ? errorHtml(state.loadError) : loadingHtml();
        $('eventsPagination').innerHTML = '';
        $('eventsSummary').textContent = '';
      } else {
        $(VIEW_META[view].root).innerHTML = state.loadError ? errorHtml(state.loadError) : loadingHtml();
      }
      return;
    }
    if (forceLoading) return;
    switch (view) {
      case 'overview': renderOverview(); break;
      case 'events': ensureEventsLoaded(); break;
      case 'behaviour': renderBehaviour(); break;
      case 'timeline': renderTimeline(); break;
      case 'network': renderNetwork(); break;
      case 'campaigns': renderCampaigns(); break;
      case 'evidence': renderEvidence(); break;
    }
  }

  function closeSidebar() {
    $('app').classList.remove('sidebar-open');
    $('mobileMenu').setAttribute('aria-expanded', 'false');
  }

  // ---------------------------------------------------------------------
  // Overview
  // ---------------------------------------------------------------------
  function metricCard(label, value, note, tone) {
    return `<div class="metric-card panel">
      <p class="metric-label">${esc(label)}</p>
      <p class="metric-value ${tone || ''}">${esc(value)}</p>
      <p class="metric-note">${esc(note || '')}</p>
    </div>`;
  }

  function renderOverview() {
    const data = state.analysis;
    const o = data.overview;
    const risk = o.event_risk_distribution || { low: 0, medium: 0, high: 0 };
    const flaggedDen = Math.max(1, o.flagged_events);
    const indicatorMax = Math.max(1, ...(o.indicator_counts || []).map((i) => i.events));
    const range = o.date_range || {};
    const disclaimers = o.disclaimers || data.disclaimers || [];

    const riskRows = [
      ['High', risk.high, 'is-danger'],
      ['Medium', risk.medium, 'is-warn'],
      ['Low', risk.low, 'is-safe']
    ].map(([name, count, tone]) => `
      <div class="risk-mix-row">
        <span class="risk-name">${name}</span>
        <span class="bar-track"><span class="bar-fill ${tone}" style="width:${Math.round((count / flaggedDen) * 100)}%"></span></span>
        <span class="risk-count">${count}</span>
      </div>`).join('');

    const indicatorRows = (o.indicator_counts || []).map((item) => `
      <div class="bar-row">
        <div class="bar-meta">
          <span class="bar-label">${esc(item.label)} <span class="muted small">· ${esc(item.category)}</span></span>
          <span class="bar-count">${item.events} event${item.events === 1 ? '' : 's'}</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((item.events / indicatorMax) * 100)}%"></div></div>
      </div>`).join('') || '<div class="empty-inline">No indicators matched in this module.</div>';

    $('overviewContent').innerHTML = `
      <div class="view-stack">
        <div class="hero-panel panel">
          <div class="workspace-head">
            <span class="step-badge">${esc(MODULE_LABELS[o.module] || o.module)}</span>
            <h2 class="workspace-title">${esc(o.dataset_name)}</h2>
            <p class="workspace-sub">Rule-based indicators for human review. Every finding below is traceable to event IDs in the supplied dataset.</p>
            <div class="hero-meta">
              <span class="chip">${esc(formatTimestamp(range.start))} → ${esc(formatTimestamp(range.end))}</span>
              <span class="chip">${o.distinct_days} active day${o.distinct_days === 1 ? '' : 's'}</span>
              <span class="chip">Dataset ID: ${esc(o.dataset_id)}</span>
              <span class="chip">Module: ${esc(o.module)}</span>
            </div>
          </div>
        </div>

        <div class="metrics-grid">
          ${metricCard('Total events', o.total_events, 'Rows analysed in the selected dataset')}
          ${metricCard('Flagged events', o.flagged_events, o.unflagged_events + ' event(s) not flagged', 'is-danger')}
          ${metricCard('Accounts', o.accounts, 'Pseudonymous senders')}
          ${metricCard('Targets', o.targets, 'Pseudonymous recipients')}
          ${metricCard('Repeated patterns', o.repeated_patterns, o.repeated_cyberbullying_patterns + ' repeated cyberbullying pattern(s)', 'is-warn')}
          ${metricCard('Campaign clusters', o.campaign_clusters, 'Possible scam leads for review', 'is-warn')}
          ${metricCard('Isolated toxicity', o.isolated_toxicity_observations, 'Single hostile messages — not a repeated pattern')}
          ${metricCard('Flagged by category', (o.bullying_flagged_events || 0) + ' / ' + (o.scam_flagged_events || 0), 'Bullying flagged / scam flagged', 'is-accent')}
        </div>

        <div class="two-col">
          <div class="panel panel-pad">
            <div class="section-head">
              <h3 class="section-title">Flagged-event review priority mix</h3>
              <p class="section-sub">Heuristic point totals, not calibrated probabilities. There are ${o.flagged_events} flagged event(s) in this module.</p>
            </div>
            <div class="risk-mix">${riskRows || '<div class="empty-inline">No flagged events.</div>'}</div>
            <div class="section-head" style="margin-top:22px">
              <h3 class="section-title">Indicator breakdown</h3>
              <p class="section-sub">Events matching each rule category (an event can match several).</p>
            </div>
            <div class="bar-list">${indicatorRows}</div>
          </div>

          <div class="stack-col">
            <div class="panel panel-pad">
              <div class="section-head">
                <h3 class="section-title">Module signals</h3>
                <p class="section-sub">What the selected module counted and what it disabled.</p>
              </div>
              <div class="definition-list">
                <div class="definition-row"><span class="def-label">Cyberbullying flagged events</span><span class="def-value">${o.bullying_flagged_events}</span></div>
                <div class="definition-row"><span class="def-label">Scam flagged events</span><span class="def-value">${o.scam_flagged_events}</span></div>
                <div class="definition-row"><span class="def-label">Possible scam campaign clusters</span><span class="def-value">${o.campaign_clusters}</span></div>
                <div class="definition-row"><span class="def-label">Repeated suspicious pairs</span><span class="def-value">${o.repeated_patterns}</span></div>
                <div class="definition-row"><span class="def-label">Isolated toxicity observations</span><span class="def-value">${o.isolated_toxicity_observations}</span></div>
              </div>
            </div>
            <div class="panel panel-pad">
              <div class="section-head">
                <h3 class="section-title">Disclaimers</h3>
              </div>
              <ul class="disclaimer-list">${disclaimers.map((d) => `<li>${esc(d)}</li>`).join('')}</ul>
            </div>
          </div>
        </div>
      </div>`;
  }

  // ---------------------------------------------------------------------
  // Event explorer
  // ---------------------------------------------------------------------
  function resetEventsState() {
    state.eventsLoadedKey = null;
    state.eventsItems = [];
    state.eventsMeta = { page: 1, pageSize: 25, total: 0, totalPages: 1 };
    state.expandedEvents.clear();
    state.eventFilters = { q: '', risk_level: '', flag: '', account_id: '', target_id: '', page: 1, page_size: 25 };
    ['eventsSearch', 'eventsRisk', 'eventsFlag', 'eventsAccount', 'eventsTarget'].forEach((id) => { $(id).value = ''; });
    $('eventsPageSize').value = '25';
    $('eventsPagination').innerHTML = '';
    $('eventsSummary').textContent = '';
  }

  function ensureEventsLoaded() {
    const key = analysisKey();
    if (state.eventsLoadedKey === key) {
      renderEventsTable();
      return;
    }
    loadEvents(1);
  }

  function readEventFilters() {
    return {
      q: $('eventsSearch').value.trim(),
      risk_level: $('eventsRisk').value,
      flag: $('eventsFlag').value,
      account_id: $('eventsAccount').value.trim(),
      target_id: $('eventsTarget').value.trim(),
      page_size: Number($('eventsPageSize').value) || 25
    };
  }

  async function loadEvents(page) {
    if (!state.analysis || state.eventsLoading) return;
    state.eventsLoading = true;
    const key = analysisKey();
    const filters = Object.assign({}, state.eventFilters, { page: page || state.eventFilters.page || 1 });
    state.eventFilters = filters;
    $('eventsTableWrap').innerHTML = loadingHtml('Loading events…');
    $('eventsPagination').innerHTML = '';
    try {
      const params = new URLSearchParams({
        dataset_id: state.datasetId,
        module: state.module,
        page: String(filters.page),
        page_size: String(filters.page_size)
      });
      ['q', 'risk_level', 'flag', 'account_id', 'target_id'].forEach((field) => {
        if (filters[field]) params.set(field, filters[field]);
      });
      const result = await api('/analysis/events?' + params.toString());
      if (key !== analysisKey()) return;
      state.eventsLoadedKey = key;
      state.eventsItems = result.items || [];
      state.eventsMeta = {
        page: result.page || 1,
        pageSize: result.page_size || filters.page_size,
        total: result.total || 0,
        totalPages: result.total_pages || 1
      };
      state.expandedEvents.clear();
      renderEventsTable();
    } catch (err) {
      $('eventsTableWrap').innerHTML = errorHtml(err.message || 'Could not load events.');
    } finally {
      state.eventsLoading = false;
    }
  }

  function renderIndicatorDetails(event) {
    const indicators = event.indicators || [];
    if (!indicators.length) return '<span class="muted">No rule-based indicators matched.</span>';
    return '<ul class="reason-list">' + indicators.map((ind) => {
      const terms = (ind.matched || []).map((m) => `<span class="chip">${esc(m)}</span>`).join('');
      return `<li><strong>${esc(ind.label)}</strong> <span class="muted">(${esc(ind.subcategory)}, +${ind.weight})</span><br>Matched: ${terms || '<span class="muted">—</span>'}</li>`;
    }).join('') + '</ul>';
  }

  function renderUrlDetails(event) {
    const urls = event.url_analysis || [];
    if (!urls.length) return '<span class="muted">No URLs found in the message or URL field.</span>';
    return '<ul class="reason-list">' + urls.map((u) => {
      const signals = (u.signals || []).map((s) => `<span class="chip">${esc(s.label)}</span>`).join('');
      return `<li><span class="mono">${esc(u.url)}</span> ${u.suspicious ? '<span class="badge badge-medium">Suspicious signals</span>' : ''}<br>${signals || '<span class="muted">No URL signals matched.</span>'}</li>`;
    }).join('') + '</ul>';
  }

  function renderRiskComponents(risk) {
    const components = risk.components || [];
    if (!components.length) return '<p class="small muted">No score components — this event was not flagged in the selected module.</p>';
    return `<table class="component-table">${components.map((c) => `
      <tr><td class="sig">${esc(c.signal)} <span class="badge badge-neutral">${esc(c.category)}</span></td><td class="det">${esc(c.detail)}</td><td class="pts">+${c.points}</td></tr>`).join('')}
      <tr><td class="sig">Total review-priority score</td><td class="det">${esc(risk.disclaimer || '')}</td><td class="pts">${risk.score}</td></tr></table>`;
  }

  function eventDetailRow(event) {
    const risk = event.risk || {};
    return `<tr class="detail-row"><td colspan="6">
      <div class="detail-full-message">${esc(event.message)}</div>
      <div class="detail-grid">
        <div class="detail-block">
          <h4>Matched indicators</h4>
          ${renderIndicatorDetails(event)}
          <h4 style="margin-top:14px">URL analysis</h4>
          ${renderUrlDetails(event)}
        </div>
        <div class="detail-block">
          <h4>Why this score was produced</h4>
          ${renderRiskComponents(risk)}
          <p class="disclaimer-note">Event ID <strong>${esc(event.event_id)}</strong> · Platform: ${esc(event.platform)} · Risk level: ${esc(risk.level)} (score ${esc(risk.score)}). Scores are heuristic review aids, not calibrated probabilities.</p>
        </div>
      </div>
    </td></tr>`;
  }

  function renderEventsTable() {
    const items = state.eventsItems;
    const meta = state.eventsMeta;
    if (!items.length) {
      $('eventsTableWrap').innerHTML = '<div class="panel empty-inline">No events match the current filters. Try clearing the search or filters.</div>';
    } else {
      const rows = items.map((event) => {
        const risk = event.risk || { level: 'none', score: 0 };
        const expanded = state.expandedEvents.has(event.event_id);
        const flags = [];
        if (event.flags.cyberbullying) flags.push('<span class="badge badge-cyber">Cyberbullying</span>');
        if (event.flags.scam) flags.push('<span class="badge badge-scam">Scam</span>');
        if (!flags.length) flags.push('<span class="badge badge-neutral">None</span>');
        const indLabels = (event.indicators || []).slice(0, 2).map((i) => `<span class="chip">${esc(i.label)}</span>`).join('') +
          ((event.indicators || []).length > 2 ? `<span class="chip">+${event.indicators.length - 2}</span>` : '');
        return `<tr class="event-row is-${esc(risk.level)} ${event.flagged ? 'is-flagged' : ''}" data-event-id="${esc(event.event_id)}">
            <td><span class="evt-id">${esc(event.event_id)}</span></td>
            <td class="nowrap small muted">${esc(formatTimestamp(event.timestamp))}</td>
            <td class="pair-cell"><strong>${esc(event.account_id)}</strong> → ${esc(event.target_id)}</td>
            <td><div class="message-cell">${esc(truncate(event.message, 120))}</div><div class="chip-row" style="margin-top:6px">${indLabels || '<span class="muted small">No indicators</span>'}</div></td>
            <td>${flags.join(' ')}</td>
            <td class="nowrap">${riskBadge(risk.level, true)} <span class="small muted">${risk.score}</span></td>
          </tr>` + (expanded ? eventDetailRow(event) : '');
      }).join('');
      $('eventsTableWrap').innerHTML = `<div class="table-wrap"><table class="data-table">
        <thead><tr><th>Event</th><th>When (UTC)</th><th>Sender → Target</th><th>Message &amp; indicators</th><th>Flags</th><th>Priority</th></tr></thead>
        <tbody>${rows}</tbody></table></div>`;
      $('eventsTableWrap').querySelectorAll('.event-row').forEach((row) => {
        row.addEventListener('click', () => {
          const id = row.dataset.eventId;
          if (state.expandedEvents.has(id)) state.expandedEvents.delete(id);
          else state.expandedEvents.add(id);
          renderEventsTable();
        });
      });
    }

    const start = meta.total ? (meta.page - 1) * meta.pageSize + 1 : 0;
    const end = Math.min(meta.total, meta.page * meta.pageSize);
    $('eventsSummary').textContent = meta.total
      ? `Showing ${start}–${end} of ${meta.total} event(s) · page ${meta.page} of ${meta.totalPages}`
      : 'No matching events';
    $('eventsPagination').innerHTML = `
      <span class="page-info">Page ${meta.page} of ${meta.totalPages} · ${meta.total} matching event(s)</span>
      <div class="page-buttons">
        <button type="button" class="btn btn-ghost btn-sm" id="eventsPrevBtn" ${meta.page <= 1 ? 'disabled' : ''}>← Previous</button>
        <button type="button" class="btn btn-ghost btn-sm" id="eventsNextBtn" ${meta.page >= meta.totalPages ? 'disabled' : ''}>Next →</button>
      </div>`;
    $('eventsPrevBtn').addEventListener('click', () => loadEvents(meta.page - 1));
    $('eventsNextBtn').addEventListener('click', () => loadEvents(meta.page + 1));
  }

  // ---------------------------------------------------------------------
  // Reusable finding card
  // ---------------------------------------------------------------------
  function metricsText(metrics) {
    if (!metrics) return '';
    const parts = [];
    if (metrics.hostile_events != null) parts.push(metrics.hostile_events + ' hostile events');
    if (metrics.flagged_events != null) parts.push(metrics.flagged_events + ' flagged events');
    if (metrics.distinct_days != null) parts.push(metrics.distinct_days + ' day(s)');
    if (metrics.distinct_targets != null) parts.push(metrics.distinct_targets + ' target(s)');
    if (metrics.max_message_similarity != null) parts.push('max similarity ' + metrics.max_message_similarity);
    return parts.join(' · ');
  }

  function findingCard(finding) {
    const risk = finding.risk || { score: 0, level: 'none', components: [], reasons: [], disclaimer: '' };
    const components = (risk.components || []).map((c) => `
      <tr><td class="sig">${esc(c.signal)}</td><td class="det">${esc(c.detail)}</td><td class="pts">+${c.points}</td></tr>`).join('');
    const reasons = (risk.reasons || []).map((r) => `<li>${esc(r)}</li>`).join('');
    const matchTerms = finding.matched_terms && finding.matched_terms.length
      ? `<div class="finding-section"><h4>Matched indicator terms</h4>${chips(finding.matched_terms)}</div>` : '';
    const sharedDomains = finding.shared_domains && finding.shared_domains.length
      ? `<div class="finding-section"><h4>Shared link domains</h4>${chips(finding.shared_domains.map((d) => d.domain + ' (' + d.count + '×)'))}</div>` : '';
    const templates = finding.shared_templates && finding.shared_templates.length
      ? `<div class="finding-section"><h4>Repeated templates (${finding.shared_templates.length})</h4>${finding.shared_templates.map((t) => `<div class="template-code">${esc(t.template)}</div><div class="template-meta"><span class="chip">${t.count} event(s)</span> ${eventChips(t.event_ids)}</div>`).join('')}</div>` : '';
    const alternatives = (finding.alternative_explanations || []).map((a) => `<li>${esc(a)}</li>`).join('');
    const metricLine = metricsText(finding.metrics);

    return `<article class="finding-card panel">
      <div class="finding-card-head">
        <span class="badge badge-info">${esc(finding.id)}</span>
        ${categoryBadge(finding.category)}
        <span class="badge badge-neutral">${esc(PATTERN_LABELS[finding.pattern_type] || finding.pattern_type)}</span>
        ${riskBadge(risk.level)}
        <span class="finding-score">Heuristic score ${risk.score} · not a calibrated probability</span>
      </div>
      <h3 class="finding-card-title">${esc(finding.title)}</h3>
      <div class="kv-line"><strong>Accounts:</strong> ${chips(finding.account_ids)}</div>
      <div class="kv-line"><strong>Targets:</strong> ${chips(finding.target_ids)}</div>
      <div class="kv-line"><strong>Supporting event IDs:</strong> ${eventChips(finding.event_ids)}</div>
      ${metricLine ? `<p class="small muted">${esc(metricLine)}</p>` : ''}
      <div class="finding-section">
        <h4>Reasons (score components)</h4>
        ${reasons ? `<ul class="reason-list">${reasons}</ul>` : '<p class="small muted">No score components recorded.</p>'}
        ${components ? `<table class="component-table">${components}</table>` : ''}
      </div>
      ${matchTerms}
      ${sharedDomains}
      ${templates}
      <details class="disclosure">
        <summary>Uncertainty &amp; alternative explanations</summary>
        <p style="margin-bottom:8px"><strong>Uncertainty:</strong> ${esc(finding.uncertainty || 'Not provided.')}</p>
        ${alternatives ? `<ul>${alternatives}</ul>` : '<p class="muted">No alternative explanations listed.</p>'}
      </details>
      <p class="disclaimer-note">${esc(risk.disclaimer || finding.disclaimer || '')}</p>
    </article>`;
  }

  // ---------------------------------------------------------------------
  // Behaviour
  // ---------------------------------------------------------------------
  function renderBehaviour() {
    const b = state.analysis.behaviour;
    const summary = b.summary || {};
    const repeated = b.repeated_patterns || [];
    const isolated = b.isolated_observations || [];
    const pairs = b.pairs || [];
    const accounts = b.accounts || [];
    const targets = b.targets || [];

    const pairRows = pairs.map((p) => {
      const rep = [];
      if (p.repeated_bullying) rep.push('<span class="badge badge-high">Repeated bullying</span>');
      if (p.repeated_scam) rep.push('<span class="badge badge-medium">Repeated scam</span>');
      return `<tr>
        <td><strong>${esc(p.account_id)}</strong></td>
        <td>${esc(p.target_id)}</td>
        <td class="num">${p.event_count}</td>
        <td class="num">${p.flagged_events}</td>
        <td class="num">${p.bullying_events}</td>
        <td class="num">${p.scam_events}</td>
        <td class="num">${p.distinct_days}</td>
        <td class="num">${p.max_message_similarity}</td>
        <td>${rep.join(' ') || '<span class="muted small">—</span>'}</td>
        <td class="nowrap">${riskBadge(p.risk.level, true)} <span class="small muted">${p.risk.score}</span></td>
        <td>${eventChips(p.flagged_event_ids)}</td>
      </tr>`;
    }).join('');

    const accountRows = accounts.map((a) => `<tr>
        <td><strong>${esc(a.account_id)}</strong></td>
        <td class="num">${a.total_events}</td>
        <td class="num">${a.flagged_events}</td>
        <td class="num">${a.distinct_targets}</td>
        <td class="num">${a.distinct_days}</td>
        <td class="nowrap">${riskBadge(a.risk.level, true)} <span class="small muted">${a.risk.score}</span></td>
        <td>${eventChips(a.flagged_event_ids)}</td>
      </tr>`).join('');

    const targetRows = targets.map((t) => `<tr>
        <td><strong>${esc(t.target_id)}</strong></td>
        <td class="num">${t.total_events}</td>
        <td class="num">${t.flagged_events}</td>
        <td class="num">${t.distinct_accounts}</td>
        <td>${chips(t.account_ids)}</td>
        <td>${riskBadge(t.max_event_risk_level, true)}</td>
        <td>${eventChips(t.flagged_event_ids)}</td>
      </tr>`).join('');

    const isolatedHtml = isolated.length
      ? `<div class="isolated-list">${isolated.map((item) => `
          <div class="isolated-item">
            <div class="isolated-main">
              <div class="isolated-pair">${esc(item.account_id)} → ${esc(item.target_id)} ${riskBadge(item.event_risk_level, true)}</div>
              <p>${esc(item.reason)}</p>
              <div class="kv-line"><strong>Event ID(s):</strong> ${eventChips(item.event_ids)}</div>
            </div>
          </div>`).join('')}</div>`
      : '<div class="panel empty-inline">No isolated toxicity observations in this module.</div>';

    $('behaviourContent').innerHTML = `
      <div class="view-stack">
        <div class="summary-strip">
          <div class="metric-card panel"><p class="metric-label">Account/target pairs</p><p class="metric-value">${summary.pairs || 0}</p></div>
          <div class="metric-card panel"><p class="metric-label">Repeated patterns</p><p class="metric-value is-warn">${summary.repeated_patterns || 0}</p></div>
          <div class="metric-card panel"><p class="metric-label">Isolated observations</p><p class="metric-value is-accent">${summary.isolated_observations || 0}</p></div>
          <div class="metric-card panel"><p class="metric-label">Active accounts</p><p class="metric-value">${accounts.length}</p></div>
        </div>
        <div class="inline-help" style="margin-top:0">${esc(b.note || '')}</div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Repeated interaction patterns</h3>
            <p class="section-sub">Patterns that met the repetition threshold. Each finding lists its supporting event IDs, reasons, uncertainty and alternative explanations.</p>
          </div>
          ${repeated.length ? `<div class="view-stack">${repeated.map(findingCard).join('')}</div>` : '<div class="empty-inline">No repeated patterns met the review threshold for this module.</div>'}
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Isolated observations (not repeated patterns)</h3>
            <p class="section-sub">A single hostile message can be hurtful, but on its own it does not establish persistent harassment or repeated targeting.</p>
          </div>
          ${isolatedHtml}
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Account → target pairs</h3>
            <p class="section-sub">Sorted by review-priority score (descending).</p>
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Account</th><th>Target</th><th class="num">Events</th><th class="num">Flagged</th><th class="num">Bully</th><th class="num">Scam</th><th class="num">Days</th><th class="num">Max sim.</th><th>Repeated?</th><th>Priority</th><th>Flagged event IDs</th></tr></thead>
            <tbody>${pairRows || '<tr><td colspan="11" class="empty-inline">No pairs.</td></tr>'}</tbody>
          </table></div>
        </div>

        <div class="two-col">
          <div class="panel panel-pad">
            <div class="section-head">
              <h3 class="section-title">Account summaries</h3>
              <p class="section-sub">Sorted by review-priority score.</p>
            </div>
            <div class="table-wrap"><table class="data-table">
              <thead><tr><th>Account</th><th class="num">Total</th><th class="num">Flagged</th><th class="num">Targets</th><th class="num">Days</th><th>Priority</th><th>Flagged event IDs</th></tr></thead>
              <tbody>${accountRows || '<tr><td colspan="7" class="empty-inline">No accounts.</td></tr>'}</tbody>
            </table></div>
          </div>
          <div class="panel panel-pad">
            <div class="section-head">
              <h3 class="section-title">Target summaries</h3>
              <p class="section-sub">Pseudonymous targets and their flagged events.</p>
            </div>
            <div class="table-wrap"><table class="data-table">
              <thead><tr><th>Target</th><th class="num">Total</th><th class="num">Flagged</th><th class="num">Accounts</th><th>Flagged by</th><th>Max event priority</th><th>Flagged event IDs</th></tr></thead>
              <tbody>${targetRows || '<tr><td colspan="7" class="empty-inline">No targets.</td></tr>'}</tbody>
            </table></div>
          </div>
        </div>
      </div>`;
  }

  // ---------------------------------------------------------------------
  // Timeline
  // ---------------------------------------------------------------------
  function renderTimeline() {
    const t = state.analysis.timeline;
    const series = t.series || [];
    if (!series.length) {
      $('timelineContent').innerHTML = '<div class="panel empty-inline">No events to show on the timeline.</div>';
      return;
    }
    const W = Math.max(760, series.length * 86 + 90);
    const H = 320;
    const padL = 46, padR = 18, padT = 24, padB = 58;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const maxTotal = Math.max(1, ...series.map((s) => s.total));
    const slot = plotW / series.length;
    const barW = Math.min(46, slot * 0.56);
    const baseY = padT + plotH;

    let svg = `<svg class="timeline-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Daily event activity chart">`;
    for (let tick = 0; tick <= 4; tick++) {
      const value = Math.round((maxTotal * tick) / 4);
      const y = baseY - (plotH * tick) / 4;
      svg += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#1f2d42" stroke-width="1"/>`;
      svg += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" font-size="10" fill="#6b7f99">${value}</text>`;
    }
    series.forEach((row, i) => {
      const totalH = (row.total / maxTotal) * plotH;
      const flaggedH = (row.flagged / maxTotal) * plotH;
      const x = padL + i * slot + (slot - barW) / 2;
      const totalY = baseY - totalH;
      const flagY = baseY - flaggedH;
      svg += `<g><title>${esc(row.date)}: ${row.total} total, ${row.flagged} flagged, ${row.cyberbullying} cyberbullying, ${row.scam} scam</title>`;
      svg += `<rect x="${x}" y="${totalY}" width="${barW}" height="${Math.max(0, totalH)}" rx="4" fill="#4f9cf9" fill-opacity="0.45"/>`;
      if (row.flagged > 0) {
        svg += `<rect x="${x}" y="${flagY}" width="${barW}" height="${Math.max(0, flaggedH)}" rx="4" fill="#f06a6a" fill-opacity="0.88"/>`;
      }
      svg += `<text x="${x + barW / 2}" y="${Math.max(12, totalY - 6)}" text-anchor="middle" font-size="10" fill="#e8eef7">${row.total}</text>`;
      svg += `<text x="${x + barW / 2}" y="${baseY + 18}" text-anchor="middle" font-size="10" fill="#93a4bd">${esc(row.date.slice(5))}</text>`;
      svg += '</g>';
    });
    svg += '</svg>';

    const rows = series.map((row) => `<tr>
      <td class="nowrap">${esc(row.date)}</td>
      <td class="num">${row.total}</td>
      <td class="num">${row.flagged}</td>
      <td class="num">${row.cyberbullying}</td>
      <td class="num">${row.scam}</td>
    </tr>`).join('');

    $('timelineContent').innerHTML = `
      <div class="view-stack">
        <div class="chart-panel panel">
          <div class="section-head">
            <h3 class="section-title">Daily event activity</h3>
            <p class="section-sub">${esc(formatTimestamp(t.start))} → ${esc(formatTimestamp(t.end))} · ${t.distinct_days} active day(s) · bucket: ${esc(t.bucket)}</p>
          </div>
          <div class="chart-legend">
            <span class="legend-item"><span class="legend-swatch is-danger"></span>Flagged events</span>
            <span class="legend-item"><span class="legend-swatch"></span>Not flagged (remaining total)</span>
          </div>
          <div class="chart-scroll">${svg}</div>
        </div>
        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Daily breakdown</h3>
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Date</th><th class="num">Total events</th><th class="num">Flagged</th><th class="num">Cyberbullying flagged</th><th class="num">Scam flagged</th></tr></thead>
            <tbody>${rows}</tbody>
          </table></div>
        </div>
      </div>`;
  }

  // ---------------------------------------------------------------------
  // Network
  // ---------------------------------------------------------------------
  function renderNetwork() {
    const net = state.analysis.network;
    const nodes = net.nodes || [];
    const edges = net.edges || [];
    if (!nodes.length) {
      $('networkContent').innerHTML = '<div class="panel empty-inline">No interaction graph data for this dataset.</div>';
      return;
    }
    const accounts = nodes.filter((n) => n.type === 'account').sort((a, b) => a.label.localeCompare(b.label));
    const targets = nodes.filter((n) => n.type === 'target').sort((a, b) => a.label.localeCompare(b.label));
    const W = 960;
    const maxRows = Math.max(accounts.length, targets.length, 1);
    const H = Math.max(420, maxRows * 34 + 100);
    const padY = 54;
    const usableH = H - padY * 2;
    const pos = {};
    function place(list, x) {
      list.forEach((node, i) => {
        const y = list.length === 1 ? H / 2 : padY + usableH * (i / (list.length - 1));
        pos[node.id] = { x: x, y: y, node: node };
      });
    }
    place(accounts, 178);
    place(targets, W - 178);

    let edgeSvg = '';
    edges.forEach((edge, index) => {
      const a = pos[edge.source];
      const b = pos[edge.target];
      if (!a || !b) return;
      const flagged = edge.flagged_weight > 0;
      const color = flagged ? (edge.scam_count > 0 ? '#f2b86e' : '#f06a6a') : '#3a5a85';
      const width = 1 + Math.min(edge.weight, 6) * 0.6;
      const bend = ((index % 7) - 3) * 12;
      const controlX = (a.x + b.x) / 2;
      const controlY = (a.y + b.y) / 2 + bend;
      const tooltip = `${edge.source_label} → ${edge.target_label}: ${edge.weight} event(s), ${edge.flagged_weight} flagged, ${edge.bullying_count} bullying, ${edge.scam_count} scam`;
      edgeSvg += `<path class="graph-edge" data-edge-index="${index}" d="M ${a.x} ${a.y} Q ${controlX} ${controlY} ${b.x} ${b.y}" stroke="${color}" stroke-width="${width}" stroke-opacity="${flagged ? 0.85 : 0.32}" stroke-linecap="round"><title>${esc(tooltip)}</title></path>`;
    });

    let nodeSvg = '';
    nodes.forEach((node) => {
      const p = pos[node.id];
      if (!p) return;
      const isAccount = node.type === 'account';
      const radius = (isAccount ? 8 : 7) + Math.min(node.event_count || 0, 6);
      const fill = isAccount ? '#4f9cf9' : '#56d69a';
      const stroke = node.repeated_pair ? '#f06a6a' : '#0b111a';
      const labelX = isAccount ? p.x - radius - 8 : p.x + radius + 8;
      const anchor = isAccount ? 'end' : 'start';
      nodeSvg += `<g class="graph-node" data-node-id="${esc(node.id)}">`;
      if (node.repeated_pair) {
        nodeSvg += `<circle cx="${p.x}" cy="${p.y}" r="${radius + 5}" fill="none" stroke="#f06a6a" stroke-opacity="0.55" stroke-width="1.4" stroke-dasharray="3 3"/>`;
      }
      nodeSvg += `<circle cx="${p.x}" cy="${p.y}" r="${radius}" fill="${fill}" stroke="${stroke}" stroke-width="2"><title>${esc(node.label + ' (' + node.type + '): ' + node.event_count + ' event(s), ' + node.flagged_events + ' flagged')}</title></circle>`;
      nodeSvg += `<text x="${labelX}" y="${p.y + 4}" text-anchor="${anchor}">${esc(node.label)}</text></g>`;
    });

    const edgeRows = edges.map((edge, index) => `<tr>
      <td>${esc(edge.source_label)}</td>
      <td>${esc(edge.target_label)}</td>
      <td class="num">${edge.weight}</td>
      <td class="num">${edge.flagged_weight}</td>
      <td class="num">${edge.bullying_count}</td>
      <td class="num">${edge.scam_count}</td>
      <td>${eventChips(edge.event_ids)}</td>
    </tr>`).join('');

    $('networkContent').innerHTML = `
      <div class="view-stack">
        <div class="panel network-panel">
          <div class="section-head">
            <h3 class="section-title">Sender → target interaction map</h3>
            <p class="section-sub">${accounts.length} account node(s) and ${targets.length} target node(s) · ${edges.length} directed edge(s). Edge width = number of observed events. Click a node or edge for details.</p>
          </div>
          <div class="legend-inline">
            <span class="legend-item"><span class="legend-swatch is-account"></span>Account node</span>
            <span class="legend-item"><span class="legend-swatch is-target"></span>Target node</span>
            <span class="legend-item"><span class="legend-swatch is-danger"></span>Flagged interaction</span>
            <span class="legend-item"><span class="legend-swatch is-warn"></span>Scam-flagged interaction</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#3a5a85"></span>Unflagged interaction</span>
            <span class="legend-item"><span class="legend-swatch" style="background:none;border:1.5px dashed #f06a6a;border-radius:50%"></span>Repeated pair (dashed ring)</span>
          </div>
          <div class="network-svg-wrap">
            <svg class="network-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Sender to target interaction graph">
              <text x="${W / 2}" y="30" text-anchor="middle" font-size="12" font-weight="600" fill="#93a4bd">Accounts (senders)</text>
              <text x="${W / 2}" y="${H - 20}" text-anchor="middle" font-size="12" font-weight="600" fill="#93a4bd">Targets (recipients)</text>
              ${edgeSvg}${nodeSvg}
            </svg>
          </div>
          <div class="network-detail" id="networkDetail">Click a node or edge to inspect its event count and edge weight. ${esc(net.disclaimer || '')}</div>
          <p class="disclaimer-note">${esc(net.disclaimer || '')}</p>
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Interaction edges</h3>
            <p class="section-sub">All observed sender → target pairs in this dataset.</p>
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Sender</th><th>Target</th><th class="num">Weight</th><th class="num">Flagged</th><th class="num">Bullying</th><th class="num">Scam</th><th>Event IDs</th></tr></thead>
            <tbody>${edgeRows}</tbody>
          </table></div>
        </div>
      </div>`;

    const detail = $('networkDetail');
    $('networkContent').querySelectorAll('.graph-node').forEach((el) => {
      el.addEventListener('click', () => {
        const found = nodes.find((n) => n.id === el.dataset.nodeId);
        if (!found) return;
        detail.innerHTML = `<strong>${esc(found.label)}</strong> · ${esc(found.type)} node · ${found.event_count} event(s) · ${found.flagged_events} flagged${found.repeated_pair ? ' · part of a repeated interaction pair' : ''}.`;
      });
    });
    $('networkContent').querySelectorAll('.graph-edge').forEach((el) => {
      el.addEventListener('click', () => {
        const edge = edges[Number(el.dataset.edgeIndex)];
        if (!edge) return;
        detail.innerHTML = `<strong>${esc(edge.source_label)} → ${esc(edge.target_label)}</strong> · ${edge.weight} event(s), ${edge.flagged_weight} flagged, ${edge.bullying_count} bullying, ${edge.scam_count} scam · Event IDs: ${esc(edge.event_ids.join(', '))}`;
      });
    });
  }

  // ---------------------------------------------------------------------
  // Scam campaigns
  // ---------------------------------------------------------------------
  function renderCampaigns() {
    const c = state.analysis.campaigns;
    if (!c.enabled) {
      $('campaignsContent').innerHTML = `<div class="panel empty-inline">${esc(c.note || 'Scam analysis is not enabled for the selected module. Switch the analysis module to "Scam detection" or "Combined" to view campaigns.')}</div>`;
      return;
    }
    const clusters = c.clusters || [];
    const domains = c.shared_domains || [];
    const templates = c.repeated_templates || [];
    const multi = c.multi_target_accounts || [];

    const domainRows = domains.map((d) => `<tr>
        <td><strong>${esc(d.domain)}</strong>${d.repeated ? ' <span class="badge badge-medium">Repeated</span>' : ''}</td>
        <td class="num">${d.count}</td>
        <td>${chips(d.account_ids)}</td>
        <td>${chips(d.target_ids)}</td>
        <td>${d.urls.map((u) => `<div class="mono">${esc(u)}</div>`).join('')}</td>
        <td>${eventChips(d.event_ids)}</td>
      </tr>`).join('');

    const templateHtml = templates.map((t) => `<div class="template-item">
        <div class="template-code">${esc(t.template)}</div>
        <div class="template-meta">
          <span class="badge badge-medium">${t.count} event(s)</span>
          <span>Accounts:</span> ${chips(t.account_ids)}
          <span>Targets:</span> ${chips(t.target_ids)}
        </div>
        <div class="kv-line"><strong>Event IDs:</strong> ${eventChips(t.event_ids)}</div>
      </div>`).join('');

    const multiRows = multi.map((a) => `<tr>
        <td><strong>${esc(a.account_id)}</strong></td>
        <td class="num">${a.scam_events}</td>
        <td class="num">${a.distinct_targets}</td>
        <td>${chips(a.target_ids)}</td>
        <td>${eventChips(a.event_ids)}</td>
        <td class="nowrap">${riskBadge(a.risk.level, true)} <span class="small muted">${a.risk.score}</span></td>
      </tr>`).join('');

    $('campaignsContent').innerHTML = `
      <div class="view-stack">
        <div class="inline-help" style="margin-top:0">${esc(c.disclaimer || '')}</div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Possible campaign clusters</h3>
            <p class="section-sub">Accounts linked by shared templates, domains, text similarity or timing. These are leads for human review — not proof of common ownership or coordination.</p>
          </div>
          ${clusters.length ? `<div class="view-stack">${clusters.map(findingCard).join('')}</div>` : '<div class="empty-inline">No possible campaign clusters met the review thresholds.</div>'}
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Shared links &amp; domains</h3>
            <p class="section-sub">Domains observed in scam-flagged events that contain URLs.</p>
          </div>
          ${domains.length ? `<div class="table-wrap"><table class="data-table">
            <thead><tr><th>Domain</th><th class="num">Events</th><th>Accounts</th><th>Targets</th><th>URLs</th><th>Event IDs</th></tr></thead>
            <tbody>${domainRows}</tbody></table></div>` : '<div class="empty-inline">No URLs were found in scam-flagged events.</div>'}
        </div>

        <div class="two-col">
          <div class="panel panel-pad">
            <div class="section-head">
              <h3 class="section-title">Repeated message templates</h3>
              <p class="section-sub">Message text normalised by replacing URLs and numbers.</p>
            </div>
            ${templateHtml ? `<div class="template-list">${templateHtml}</div>` : '<div class="empty-inline">No repeated templates met the threshold.</div>'}
          </div>
          <div class="panel panel-pad">
            <div class="section-head">
              <h3 class="section-title">Accounts messaging multiple targets</h3>
              <p class="section-sub">Accounts with repeated suspicious messages to 2+ targets.</p>
            </div>
            ${multi.length ? `<div class="table-wrap"><table class="data-table">
              <thead><tr><th>Account</th><th class="num">Events</th><th class="num">Targets</th><th>Target IDs</th><th>Event IDs</th><th>Priority</th></tr></thead>
              <tbody>${multiRows}</tbody></table></div>` : '<div class="empty-inline">No multi-target accounts found.</div>'}
          </div>
        </div>
      </div>`;
  }

  // ---------------------------------------------------------------------
  // Evidence + markdown report
  // ---------------------------------------------------------------------
  function inlineMd(text) {
    return esc(text)
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
  }

  function markdownToHtml(md) {
    const lines = String(md || '').split(/\r?\n/);
    const html = [];
    let inList = false;
    let tableRows = [];
    const isTableLine = (line) => /^\s*\|.*\|\s*$/.test(line);
    const splitRow = (line) => line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
    const isSeparator = (row) => row.length > 0 && row.every((cell) => /^:?-{3,}:?$/.test(cell));
    const closeList = () => { if (inList) { html.push('</ul>'); inList = false; } };
    const flushTable = () => {
      if (!tableRows.length) return;
      const rows = tableRows.map(splitRow);
      tableRows = [];
      const hasHeader = rows.length >= 2 && isSeparator(rows[1]);
      let out = '<div class="md-table-wrap"><table>';
      let start = 0;
      if (hasHeader) {
        out += '<thead><tr>' + rows[0].map((c) => `<th>${inlineMd(c)}</th>`).join('') + '</tr></thead>';
        start = 2;
      }
      out += '<tbody>';
      for (let r = start; r < rows.length; r++) {
        if (isSeparator(rows[r])) continue;
        out += '<tr>' + rows[r].map((c) => `<td>${inlineMd(c)}</td>`).join('') + '</tr>';
      }
      out += '</tbody></table></div>';
      html.push(out);
    };
    for (const line of lines) {
      if (isTableLine(line)) {
        closeList();
        tableRows.push(line);
        continue;
      }
      flushTable();
      const trimmed = line.trim();
      if (!trimmed) { closeList(); continue; }
      const heading = trimmed.match(/^(#{1,3})\s+(.*)$/);
      if (heading) {
        closeList();
        const level = heading[1].length;
        html.push(`<h${level}>${inlineMd(heading[2])}</h${level}>`);
        continue;
      }
      if (trimmed.startsWith('> ')) {
        closeList();
        html.push(`<blockquote>${inlineMd(trimmed.slice(2))}</blockquote>`);
        continue;
      }
      if (trimmed.startsWith('- ')) {
        if (!inList) { html.push('<ul>'); inList = true; }
        html.push(`<li>${inlineMd(trimmed.slice(2))}</li>`);
        continue;
      }
      closeList();
      html.push(`<p>${inlineMd(trimmed)}</p>`);
    }
    closeList();
    flushTable();
    return html.join('');
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function renderEvidence() {
    const ev = state.analysis.evidence;
    const counts = ev.summary_counts || {};
    const findings = ev.findings || [];
    const isolated = ev.isolated_observations || [];
    const md = (state.analysis.report && state.analysis.report.markdown) || '';

    const isolatedHtml = isolated.length
      ? `<div class="isolated-list">${isolated.map((item) => `<div class="isolated-item">
          <div class="isolated-main">
            <div class="isolated-pair">${esc(item.account_id)} → ${esc(item.target_id)} ${riskBadge(item.event_risk_level, true)}</div>
            <p>${esc(item.reason)}</p>
            <div class="kv-line"><strong>Event ID(s):</strong> ${eventChips(item.event_ids)}</div>
          </div></div>`).join('')}</div>`
      : '<div class="empty-inline">No isolated observations in this module.</div>';

    $('evidenceContent').innerHTML = `
      <div class="view-stack">
        <div class="summary-strip">
          <div class="metric-card panel"><p class="metric-label">Total findings</p><p class="metric-value is-warn">${counts.total_findings || 0}</p><p class="metric-note">For human review</p></div>
          <div class="metric-card panel"><p class="metric-label">Repeated cyberbullying patterns</p><p class="metric-value">${counts.repeated_cyberbullying_patterns || 0}</p></div>
          <div class="metric-card panel"><p class="metric-label">Scam-related findings</p><p class="metric-value">${counts.scam_related_findings || 0}</p></div>
          <div class="metric-card panel"><p class="metric-label">Isolated observations</p><p class="metric-value is-accent">${counts.isolated_observations || 0}</p></div>
        </div>

        <div>
          <div class="section-head">
            <h3 class="section-title">Findings</h3>
            <p class="section-sub">Each finding lists supporting event IDs, matched indicators, scoring reasons, uncertainty and alternative explanations.</p>
          </div>
          ${findings.length ? `<div class="view-stack">${findings.map(findingCard).join('')}</div>` : '<div class="panel empty-inline">No repeated patterns or possible campaign clusters met the review thresholds for this module.</div>'}
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Isolated observations (not repeated patterns)</h3>
            <p class="section-sub">Single hostile messages that were flagged individually but not as repeated behaviour.</p>
          </div>
          ${isolatedHtml}
        </div>

        <div class="panel panel-pad">
          <div class="section-head">
            <h3 class="section-title">Disclaimers</h3>
          </div>
          <ul class="disclaimer-list">${(ev.disclaimers || []).map((d) => `<li>${esc(d)}</li>`).join('')}</ul>
        </div>

        <div class="panel report-panel">
          <div class="subhead-row">
            <div>
              <h3 class="section-title">Evidence-grounded report</h3>
              <p class="section-sub">Generated at ${esc(ev.generated_at || '')} for dataset ${esc(ev.dataset_name || ev.dataset_id || '')}.</p>
            </div>
            <div class="report-toolbar">
              <button type="button" class="btn btn-primary btn-sm" id="downloadReportBtn">Download .md</button>
              <button type="button" class="btn btn-ghost btn-sm" id="copyReportBtn">Copy markdown</button>
            </div>
          </div>
          <div class="markdown-body" id="reportBody">${markdownToHtml(md)}</div>
        </div>
      </div>`;

    $('downloadReportBtn').addEventListener('click', () => {
      const safe = (state.datasetId + '-' + state.module).replace(/[^a-z0-9_-]/gi, '_');
      downloadFile('evidence-summary-' + safe + '.md', md, 'text/markdown;charset=utf-8');
      showToast('Evidence summary downloaded.');
    });
    $('copyReportBtn').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(md);
        showToast('Evidence summary copied to clipboard.');
      } catch (err) {
        showToast('Clipboard unavailable in this browser.');
      }
    });
  }

  // ---------------------------------------------------------------------
  // Static event wiring
  // ---------------------------------------------------------------------
  function bindStaticEvents() {
    $('mobileMenu').addEventListener('click', () => {
      const open = $('app').classList.toggle('sidebar-open');
      $('mobileMenu').setAttribute('aria-expanded', String(open));
    });
    $('sidebarOverlay').addEventListener('click', closeSidebar);

    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => setView(btn.dataset.view));
    });

    $('datasetSelect').addEventListener('change', async (e) => {
      state.datasetId = e.target.value;
      renderDatasetSelect();
      resetEventsState();
      hideGlobalError();
      await loadAnalysis();
    });

    $('refreshDatasetsBtn').addEventListener('click', async () => {
      try {
        await loadDatasets(false);
        state.cache.clear();
        resetEventsState();
        await loadAnalysis();
        showToast('Datasets refreshed.');
      } catch (err) {
        showGlobalError('Could not refresh datasets: ' + err.message);
      }
    });

    $('csvFile').addEventListener('change', () => {
      const file = $('csvFile').files && $('csvFile').files[0];
      $('uploadFileName').textContent = file
        ? `${file.name} (${Math.ceil(file.size / 1024)} KB)`
        : 'Required: event_id, account_id, target_id, timestamp, message';
    });
    $('uploadBtn').addEventListener('click', handleUpload);
    $('deleteDatasetBtn').addEventListener('click', handleDeleteDataset);

    document.querySelectorAll('.module-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (state.module === btn.dataset.module) return;
        state.module = btn.dataset.module;
        document.querySelectorAll('.module-btn').forEach((b) => b.classList.toggle('active', b === btn));
        resetEventsState();
        hideGlobalError();
        await loadAnalysis();
      });
    });

    $('eventsForm').addEventListener('submit', (e) => {
      e.preventDefault();
      if (!state.analysis) return;
      state.eventFilters = Object.assign(readEventFilters(), { page: 1 });
      state.expandedEvents.clear();
      state.eventsLoadedKey = null;
      loadEvents(1);
    });
    $('eventsResetBtn').addEventListener('click', () => {
      resetEventsState();
      if (state.analysis && state.currentView === 'events') loadEvents(1);
    });
  }

  // ---------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------
  async function init() {
    bindStaticEvents();
    state.apiBase = await detectApiBase();
    try {
      const health = await api('/health');
      setApiStatus('online', health.version);
      await loadDatasets(true);
    } catch (err) {
      setApiStatus('offline');
      state.loadError = err.message || 'Backend not reachable';
      showGlobalError(
        'Cannot reach the backend API at ' + state.apiBase + '. Start it with "python -m backend.run" from the repo root, ' +
        'then open http://127.0.0.1:5000. Current error: ' + state.loadError
      );
      renderCurrentView();
    }
  }

  setApiStatus('connecting');
  init();
})();
