/**
 * Mahamaya Shield — Proof of Concept Frontend
 * Guided 3-step flow.
 * Simulated scanning & action flow. No real platform data is accessed.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const PLATFORM_LABELS = {
    instagram: 'Instagram',
    x: 'X (Twitter)',
    facebook: 'Facebook',
    tiktok: 'TikTok',
    youtube: 'YouTube'
  };

  const ACTION_LABELS = {
    report: 'Submitted platform safety report with selected evidence',
    block: 'Prepared block & mute list for offending accounts',
    evidence: 'Generated timestamped evidence report',
    guardian: 'Prepared summary for a trusted contact'
  };

  const REPORT_LABELS = {
    insult: 'Harassment / Insults',
    threat: 'Threats',
    hate: 'Hate speech',
    doxxing: 'Privacy / Doxxing',
    sexual: 'Unwanted sexual content',
    safe: 'No harmful pattern detected'
  };

  const SCAN_STAGES = [
    'Connecting to platform',
    'Fetching public profile',
    'Collecting public comments',
    'Checking inbox messages',
    'Analysing for harmful patterns',
    'Finalising report'
  ];

  const PUBLIC_FINDINGS = [
    {
      author: 'toxic_ray', source: 'comment', time: '2h ago',
      text: 'Nobody wants you here. Just delete your account and stop posting, loser.',
      severity: 'high', category: 'insult', reason: 'Direct insult + pressure to leave the platform'
    },
    {
      author: 'anon_771', source: 'comment', time: '5h ago',
      text: 'We know where you live. Keep posting this stuff and you will regret it.',
      severity: 'high', category: 'threat', reason: 'Implied physical threat and intimidation'
    },
    {
      author: 'kyle.m', source: 'reply', time: '1d ago',
      text: 'You are seriously pathetic. Everyone is laughing at you right now.',
      severity: 'medium', category: 'insult', reason: 'Humiliation-based harassment'
    },
    {
      author: 'shadow_404', source: 'comment', time: '2d ago',
      text: 'People like you should not be allowed online. Go back where you came from.',
      severity: 'high', category: 'hate', reason: 'Hate speech / exclusionary language'
    },
    {
      author: 'mika_b', source: 'comment', time: '3d ago',
      text: 'Nice photo! Love the lighting on this one.',
      severity: 'safe', category: 'safe', reason: 'Supportive comment; no harmful pattern detected'
    },
    {
      author: 'random_user19', source: 'reply', time: '4d ago',
      text: 'Stop replying to everyone, you are cringe and should stay quiet.',
      severity: 'medium', category: 'insult', reason: 'Silencing / demeaning language'
    }
  ];

  const INBOX_FINDINGS = [
    {
      author: 'toxic_ray', source: 'inbox', time: '3h ago',
      text: 'Send me your address or I will make sure your school finds out everything about you.',
      severity: 'high', category: 'doxxing', reason: 'Coercion + implied threat to expose private information'
    },
    {
      author: 'unknown_acct', source: 'inbox', time: '1d ago',
      text: 'Hey, just checking in — are you okay? Saw some nasty comments on your last post.',
      severity: 'safe', category: 'safe', reason: 'Supportive message; no harmful pattern detected'
    },
    {
      author: 'anon_771', source: 'inbox', time: '2d ago',
      text: 'Do not ignore me. I am going to keep messaging until you respond.',
      severity: 'medium', category: 'threat', reason: 'Repeated unwanted contact / pressure'
    },
    {
      author: 'creep_dm', source: 'inbox', time: '3d ago',
      text: 'You looked really good in that picture. Send me more privately 😉',
      severity: 'medium', category: 'sexual', reason: 'Unwanted sexualised message'
    }
  ];

  const state = {
    currentView: 'report',
    report: null,
    findings: [],
    selectedIds: new Set(),
    filter: 'all',
    actionsTaken: false,
    scanTimer: null
  };

  // ---- Navigation ----
  const TITLES = {
    report: 'Report an account',
    scan: 'Scan & detect',
    actions: 'Take action'
  };

  function setView(view) {
    if (!TITLES[view]) return;
    state.currentView = view;

    document.querySelectorAll('.view').forEach((el) => {
      el.classList.toggle('active', el.id === 'view-' + view);
    });
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === view);
    });
    $('pageTitle').textContent = TITLES[view];

    // Step tracker + completion states
    const done = {
      report: Boolean(state.report),
      scan: state.findings.length > 0,
      actions: state.actionsTaken
    };
    document.querySelectorAll('[data-stepper]').forEach((el) => {
      const step = el.dataset.stepper;
      el.classList.toggle('done', done[step] && state.currentView !== step);
      el.classList.toggle('active', state.currentView === step);
    });
    document.querySelectorAll('.nav-item[data-view]').forEach((el) => {
      el.classList.toggle('done', Boolean(done[el.dataset.view]));
    });
    document.querySelector('[data-nav-done="report"]').hidden = !done.report;
    document.querySelector('[data-nav-done="actions"]').hidden = !done.actions;

    if (view === 'actions') {
      if (state.report) {
        $('actionsEmpty').hidden = true;
        $('actionsContent').hidden = false;
        renderActionsSummary();
      } else {
        $('actionsEmpty').hidden = false;
        $('actionsContent').hidden = true;
      }
    }
    if (view === 'report') updateReadyText();

    closeSidebar();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  document.querySelectorAll('.nav-item, [data-goto], [data-stepper]').forEach((el) => {
    el.addEventListener('click', () => {
      const view = el.dataset.view || el.dataset.goto || el.dataset.stepper;
      if (view) setView(view);
    });
  });

  function closeSidebar() {
    $('app').classList.remove('sidebar-open');
    $('mobileMenu').setAttribute('aria-expanded', 'false');
  }
  $('mobileMenu').addEventListener('click', () => {
    const open = $('app').classList.toggle('sidebar-open');
    $('mobileMenu').setAttribute('aria-expanded', String(open));
  });
  $('sidebarOverlay').addEventListener('click', closeSidebar);

  // ---- Report form helpers ----
  function updateToggleStates() {
    ['consentPublic', 'consentInbox'].forEach((id) => {
      const badge = document.querySelector('[data-toggle-state="' + id + '"]');
      const on = $(id).checked;
      badge.textContent = on ? 'ON' : 'OFF';
      badge.classList.toggle('is-off', !on);
    });
    updateReadyText();
  }

  function updateReadyText() {
    const username = $('username').value.trim().replace(/^@+/, '');
    const anyPermission = $('consentPublic').checked || $('consentInbox').checked;
    const platform = PLATFORM_LABELS[$('platform').value];
    if (!username) {
      $('readyText').textContent = 'Step A: type the username to continue';
    } else if (!anyPermission) {
      $('readyText').textContent = 'Step B: turn on at least one permission';
    } else {
      $('readyText').textContent = 'Ready to scan @' + username + ' on ' + platform;
    }
  }

  $('consentPublic').addEventListener('change', updateToggleStates);
  $('consentInbox').addEventListener('change', updateToggleStates);
  $('username').addEventListener('input', () => {
    if ($('formError').textContent) $('formError').textContent = '';
    updateReadyText();
  });
  $('platform').addEventListener('change', updateReadyText);

  $('reportForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const username = $('username').value.trim().replace(/^@+/, '');
    const platform = $('platform').value;
    const context = $('context').value.trim();
    const publicAllowed = $('consentPublic').checked;
    const inboxAllowed = $('consentInbox').checked;

    if (!username) {
      $('formError').textContent = 'Please type a username in box 2 first.';
      $('username').focus();
      return;
    }
    if (!publicAllowed && !inboxAllowed) {
      $('formError').textContent = 'Please turn on at least one permission above so we know what to check.';
      return;
    }
    $('formError').textContent = '';

    state.report = { username, platform, context, publicAllowed, inboxAllowed };
    state.actionsTaken = false;
    startScan();
  });

  // ---- Scan simulation ----
  function startScan() {
    clearInterval(state.scanTimer);
    setView('scan');

    $('scanEmpty').hidden = true;
    $('scanResults').hidden = true;
    $('scanLoading').hidden = false;
    $('scanProgressBar').style.width = '8%';

    const steps = $('scanSteps').querySelectorAll('.scan-step');
    steps.forEach((s) => s.classList.remove('active', 'done'));

    const stages = SCAN_STAGES.filter((_, i) => {
      if (i === 2 && !state.report.publicAllowed) return false;
      if (i === 3 && !state.report.inboxAllowed) return false;
      return true;
    });
    const stepEls = Array.from(steps).filter((el) => {
      const idx = Number(el.dataset.step);
      if (idx === 1 && !state.report.publicAllowed) return false;
      if (idx === 2 && !state.report.inboxAllowed) return false;
      return true;
    });

    let i = 0;
    const tick = () => {
      if (i > 0 && stepEls[i - 1]) {
        stepEls[i - 1].classList.remove('active');
        stepEls[i - 1].classList.add('done');
      }
      if (i >= stages.length) {
        clearInterval(state.scanTimer);
        setTimeout(finishScan, 280);
        return;
      }
      $('scanLoadingSub').textContent = stages[i];
      $('scanProgressBar').style.width = Math.min(96, Math.round(((i + 1) / stages.length) * 100)) + '%';
      if (stepEls[i]) stepEls[i].classList.add('active');
      i++;
    };
    tick();
    state.scanTimer = setInterval(tick, 560);
  }

  function finishScan() {
    const { publicAllowed, inboxAllowed } = state.report;
    let items = [];
    if (publicAllowed) items = items.concat(PUBLIC_FINDINGS);
    if (inboxAllowed) items = items.concat(INBOX_FINDINGS);

    state.findings = items.map((item, idx) => ({ id: 'f-' + idx, ...item }));
    state.selectedIds = new Set(
      state.findings.filter((f) => f.severity !== 'safe').map((f) => f.id)
    );
    state.filter = 'all';
    $('filterSeverity').value = 'all';

    $('scanLoading').hidden = true;
    $('scanResults').hidden = false;
    renderResults();
    renderFindings();
    setView('scan');

    const flagged = state.findings.filter((f) => f.severity !== 'safe').length;
    $('navScanBadge').textContent = String(flagged);
    $('navScanBadge').hidden = flagged === 0;
    showToast('Scan complete — ' + flagged + ' flagged item' + (flagged === 1 ? '' : 's') + ' found.');
  }

  function riskInfo() {
    const flagged = state.findings.filter((f) => f.severity !== 'safe');
    const high = flagged.filter((f) => f.severity === 'high').length;
    const risk = high >= 2 ? 'High' : flagged.length > 0 ? 'Medium' : 'Low';
    return { flagged, risk };
  }

  function renderResults() {
    const r = state.report;
    const { flagged, risk } = riskInfo();

    $('resultAvatar').textContent = r.username.charAt(0).toUpperCase();
    $('resultUsername').textContent = '@' + r.username;
    $('resultPlatform').textContent = PLATFORM_LABELS[r.platform];
    const sources = [];
    if (r.publicAllowed) sources.push('public comments');
    if (r.inboxAllowed) sources.push('inbox messages');
    $('resultMeta').textContent = 'Scanned just now · Demo data · ' + sources.join(' + ');

    $('statRisk').textContent = risk;
    $('statRisk').className = 'stat-value stat-value-risk' +
      (risk === 'Medium' ? ' risk-medium' : risk === 'Low' ? ' risk-low' : '');
    $('statRiskNote').textContent = risk === 'High'
      ? 'Immediate attention recommended'
      : risk === 'Medium' ? 'Review flagged content carefully'
      : 'No harmful patterns detected';

    $('statFlagged').textContent = String(flagged.length);
    $('statTotal').textContent = String(state.findings.length);

    const counts = {};
    flagged.forEach((f) => { counts[f.category] = (counts[f.category] || 0) + 1; });
    const top = Object.keys(counts).sort((a, b) => counts[b] - counts[a])[0];
    $('statCategory').textContent = top ? REPORT_LABELS[top] : 'None';

    const banner = $('resultBanner');
    banner.className = 'result-banner' + (risk === 'High' ? '' : risk === 'Medium' ? ' is-medium' : ' is-low');
    $('resultBannerTitle').textContent = flagged.length
      ? 'We found ' + flagged.length + ' item' + (flagged.length === 1 ? '' : 's') + ' that may be harmful'
      : 'No harmful content found in this demo scan';
    $('resultBannerSub').textContent = flagged.length
      ? 'Flagged items are already ticked below. Read each one and untick anything you do not want as evidence.'
      : 'You can still review the scanned items below, or start a new report with different permissions.';
  }

  function renderFindings() {
    const list = $('findingsList');
    const filter = state.filter;
    const visible = state.findings.filter((f) => {
      if (filter === 'all') return true;
      if (filter === 'flagged') return f.severity !== 'safe';
      return f.severity === filter;
    });

    if (!visible.length) {
      list.innerHTML = '<p class="findings-empty">No items match this filter. Try "All items".</p>';
    } else {
      list.innerHTML = visible.map((f) => {
        const flagged = f.severity !== 'safe';
        const checked = state.selectedIds.has(f.id);
        const sevClass = flagged ? (f.severity === 'high' ? 'sev-high' : 'sev-medium') : 'sev-safe';
        const sevText = flagged ? (f.severity === 'high' ? 'High' : 'Medium') : 'Safe';
        const sourceLabel = f.source === 'inbox' ? 'Inbox' : (f.source === 'reply' ? 'Reply' : 'Comment');

        return `
          <article class="finding ${flagged ? 'is-flagged' : ''} sev-${f.severity} ${checked ? 'selected' : ''}" data-id="${f.id}">
            <label class="finding-check" title="Select for action">
              <input type="checkbox" data-finding="${f.id}" ${checked ? 'checked' : ''} aria-label="Select item from ${escapeHtml(f.author)}">
            </label>
            <div class="finding-body">
              <div class="finding-top">
                <span class="finding-source">
                  <span class="source-tag ${f.source === 'inbox' ? 'source-inbox' : ''}">${sourceLabel}</span>
                  @${escapeHtml(f.author)}
                </span>
                <span class="severity-tag ${sevClass}">${sevText}</span>
                <span class="finding-time">${escapeHtml(f.time)}</span>
              </div>
              <p class="finding-text">${escapeHtml(f.text)}</p>
              <p class="finding-reason ${flagged ? '' : 'clean'}">
                ${flagged
                  ? '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.3 4.5l-7.4 12.8A2 2 0 0 0 4.6 20h14.8a2 2 0 0 0 1.7-2.7l-7.4-12.8a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>'
                  : '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4 12 14.01l-3-3"/></svg>'}
                <span><strong>${escapeHtml(REPORT_LABELS[f.category])}</strong> · ${escapeHtml(f.reason)}</span>
              </p>
            </div>
          </article>`;
      }).join('');
    }

    list.querySelectorAll('input[data-finding]').forEach((input) => {
      input.addEventListener('change', () => {
        const id = input.dataset.finding;
        if (input.checked) state.selectedIds.add(id);
        else state.selectedIds.delete(id);
        input.closest('.finding').classList.toggle('selected', input.checked);
        updateSelectedNote();
      });
    });

    updateSelectedNote();
  }

  function updateSelectedNote() {
    const n = state.selectedIds.size;
    $('findingsFooterNote').textContent = n + ' item' + (n === 1 ? '' : 's') + ' selected as evidence.';
    $('proceedToActionBtn').disabled = n === 0;
  }

  $('filterSeverity').addEventListener('change', (e) => {
    state.filter = e.target.value;
    renderFindings();
  });
  $('selectAllFlaggedBtn').addEventListener('click', () => {
    state.findings.filter((f) => f.severity !== 'safe').forEach((f) => state.selectedIds.add(f.id));
    renderFindings();
    showToast('All flagged items selected.');
  });
  $('clearSelectionBtn').addEventListener('click', () => {
    state.selectedIds.clear();
    renderFindings();
  });
  $('proceedToActionBtn').addEventListener('click', () => {
    if (state.selectedIds.size) setView('actions');
  });
  $('rescanBtn').addEventListener('click', () => setView('report'));

  // ---- Actions ----
  function renderActionsSummary() {
    if (!state.report) return;
    const { flagged, risk } = riskInfo();
    $('summaryAccount').textContent = '@' + state.report.username;
    $('summaryPlatform').textContent = PLATFORM_LABELS[state.report.platform];
    $('summaryRisk').textContent = risk;
    $('summarySelected').textContent = state.selectedIds.size + ' item' + (state.selectedIds.size === 1 ? '' : 's');
  }

  function selectedActions() {
    return Array.from(document.querySelectorAll('.action-check:checked')).map((el) => el.value);
  }

  function updateActionCount() {
    const n = selectedActions().length;
    $('actionCountNote').textContent = n + ' action' + (n === 1 ? '' : 's') + ' selected.';
    $('takeActionBtn').disabled = n === 0;
  }

  document.querySelectorAll('.action-check').forEach((el) => el.addEventListener('change', updateActionCount));

  $('takeActionBtn').addEventListener('click', () => {
    const actions = selectedActions();
    if (!actions.length) return;
    state.actionsTaken = true;
    setView('actions');

    $('modalBody').textContent = 'Based on ' + state.selectedIds.size + ' selected item' +
      (state.selectedIds.size === 1 ? '' : 's') + ' for @' + state.report.username +
      ' on ' + PLATFORM_LABELS[state.report.platform] + ', these steps are queued in this demo:';
    $('modalActionsList').innerHTML = actions.map((a) => `
      <div class="modal-action-item">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg>
        <span>${escapeHtml(ACTION_LABELS[a] || a)}</span>
      </div>`).join('');

    openModal();
    if (actions.includes('evidence')) downloadEvidence(actions);
  });

  function downloadEvidence(actions) {
    const lines = [
      'MAHAMAYA SHIELD — EVIDENCE REPORT (PROOF OF CONCEPT)',
      '=====================================================',
      'Generated: ' + new Date().toISOString(),
      'Reported account: @' + state.report.username,
      'Platform: ' + PLATFORM_LABELS[state.report.platform],
      'Selected evidence: ' + state.selectedIds.size + ' item(s)',
      'Actions: ' + actions.join(', '),
      'Note: ' + ($('actionNote').value.trim() || '(none)'),
      '',
      'SELECTED ITEMS',
      '--------------'
    ];
    state.findings
      .filter((f) => state.selectedIds.has(f.id))
      .forEach((f, i) => {
        lines.push(
          (i + 1) + '. [' + f.severity.toUpperCase() + '] ' + REPORT_LABELS[f.category] +
          ' | ' + f.source + ' by @' + f.author + ' (' + f.time + ')',
          '   "' + f.text + '"',
          '   Detection: ' + f.reason,
          ''
        );
      });

    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mahamaya-evidence-' + state.report.username + '.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---- Modal ----
  function openModal() {
    $('modalOverlay').classList.add('open');
    $('modalOverlay').setAttribute('aria-hidden', 'false');
    $('modalClose').focus();
  }
  function closeModal() {
    $('modalOverlay').classList.remove('open');
    $('modalOverlay').setAttribute('aria-hidden', 'true');
  }
  $('modalClose').addEventListener('click', closeModal);
  $('modalOverlay').addEventListener('click', (e) => {
    if (e.target === $('modalOverlay')) closeModal();
  });
  $('modalNewReport').addEventListener('click', () => {
    closeModal();
    resetFlow();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeModal(); closeSidebar(); }
  });

  function resetFlow() {
    $('reportForm').reset();
    $('consentPublic').checked = true;
    $('consentInbox').checked = false;
    $('formError').textContent = '';
    $('actionNote').value = '';
    state.report = null;
    state.findings = [];
    state.selectedIds.clear();
    state.actionsTaken = false;
    $('navScanBadge').hidden = true;
    $('scanEmpty').hidden = false;
    $('scanLoading').hidden = true;
    $('scanResults').hidden = true;
    $('actionsEmpty').hidden = false;
    $('actionsContent').hidden = true;
    updateToggleStates();
    setView('report');
  }

  // ---- Toast ----
  function showToast(message) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4 12 14.01l-3-3"/></svg><span></span>';
    el.querySelector('span').textContent = message;
    $('toastWrap').appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[c]);
  }

  updateToggleStates();
  updateActionCount();
  setView('report');
})();
