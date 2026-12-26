'use strict';
(() => {
  const THEME_KEY = 'niffler-theme';
  const SESSION_MSG = 'Your session has ended. Reload the page to sign in again.';
  const TOAST_MS = 6000;
  const COPY_MS = 1200;
  const TEXT_TYPES = new Set(['text', 'search', 'number', 'email', 'url', 'password']);
  const LIGHT = matchMedia('(prefers-color-scheme: light)');

  const byId = (id) => document.getElementById(id);
  const setValue = (id, value) => {
    const el = byId(id);
    if (el) el.value = value;
  };

  let toastTimer = 0;
  const toast = (message) => {
    const region = byId('toast');
    if (!region || !message) return;
    clearTimeout(toastTimer);
    region.textContent = message;
    toastTimer = setTimeout(() => {
      region.textContent = '';
    }, TOAST_MS);
  };

  // Emptied first, so the same text twice is announced twice; the last of several wins.
  let liveTimer = 0;
  const announce = (message) => {
    const live = byId('live');
    if (!live) return;
    clearTimeout(liveTimer);
    live.textContent = '';
    liveTimer = setTimeout(() => {
      live.textContent = message;
    }, 50);
  };

  const refresh = () => {
    const form = byId('findings-form');
    if (form) htmx.trigger(form, 'niffler:refresh');
  };

  const sort = (btn) => {
    const key = byId('sort-input');
    const dir = byId('dir-input');
    if (!key || !dir) return;
    dir.value = key.value === btn.dataset.sort && dir.value === 'desc' ? 'asc' : 'desc';
    key.value = btn.dataset.sort;
    refresh();
  };

  const show = (btn) => {
    setValue('show-input', btn.dataset.show);
    refresh();
  };

  const clearFilters = () => {
    const form = byId('findings-form');
    if (!form) return;
    for (const name of ['triage', 'host', 'rule', 'q']) {
      const field = form.elements.namedItem(name);
      if (field) field.value = '';
    }
    setValue('export-input', '');
    setValue('show-input', 'all');
    refresh();
  };

  const clearExport = (_link, e) => {
    e.preventDefault();
    setValue('export-input', '');
    refresh();
  };

  // A slot counts as loaded once a successful swap put elements in it; the loading and
  // failure messages are bare text, so the next click fetches again.
  const disclose = (btn) => {
    const region = byId(btn.getAttribute('aria-controls'));
    const slot = document.querySelector(btn.getAttribute('hx-target'));
    if (!region || !slot) return;
    const open = (on) => {
      region.hidden = !on;
      btn.setAttribute('aria-expanded', String(on));
    };
    if (slot.firstElementChild === null) {
      open(true);
      slot.textContent = 'Loading\u2026';
      htmx.trigger(btn, 'niffler:load');
      return;
    }
    open(region.hidden);
  };

  const copyTimers = new WeakMap();
  const copy = (btn) => {
    const text = btn.dataset.copy || '';
    if (btn.dataset.label === undefined) btn.dataset.label = btn.textContent;
    const flash = (message, ok) => {
      clearTimeout(copyTimers.get(btn));
      btn.style.minWidth = `${btn.getBoundingClientRect().width}px`;
      btn.textContent = message;
      announce(message);
      btn.classList.toggle('copied', ok);
      copyTimers.set(btn, setTimeout(() => {
        btn.textContent = btn.dataset.label;
        btn.classList.remove('copied');
        btn.style.minWidth = '';
      }, COPY_MS));
    };
    const fallback = () => {
      const buffer = document.createElement('textarea');
      buffer.className = 'clip-buffer';
      buffer.readOnly = true;
      buffer.value = text;
      document.body.appendChild(buffer);
      buffer.select();
      let ok = false;
      try {
        ok = document.execCommand('copy');
      } catch (_) {
        ok = false;
      }
      buffer.remove();
      btn.focus({ preventScroll: true });
      flash(ok ? 'Copied' : 'Failed', ok);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => flash('Copied', true), fallback);
    } else {
      fallback();
    }
  };

  const plural = (n, noun) => `${n} ${noun}${n === 1 ? '' : 's'}`;

  const noteStatus = (form, text) => {
    const status = form ? form.querySelector('.note-status') : null;
    // Written only when it differs: the status is a live region.
    if (status && status.textContent !== text) status.textContent = text;
  };
  const requestFailed = (elt) => {
    noteStatus(elt.closest('.note-form'), 'Not saved');
    if (elt.id === 'findings-form') leftAt = -1;
  };

  // Text typed into a note but not saved, by textarea id: a table refresh drops the textarea.
  const drafts = new Map();
  const editNote = (input) => {
    if (input.value === input.defaultValue) {
      drafts.delete(input.id);
      noteStatus(input.form, '');
    } else {
      drafts.set(input.id, input.value);
      noteStatus(input.form, 'Unsaved changes');
    }
  };
  const noteSaved = (form, saved) => {
    const input = form.querySelector('.note-input');
    if (!input) return;
    input.defaultValue = saved;
    if (input.value === saved) drafts.delete(input.id);
    else editNote(input);
  };
  const restoreDrafts = () => {
    for (const input of document.querySelectorAll('.note-input')) {
      const draft = drafts.get(input.id);
      if (draft === undefined || draft === input.value) continue;
      input.value = draft;
      noteStatus(input.form, 'Unsaved changes');
    }
  };

  // Where a row stood whose change took it out of the active filter. The reload that follows
  // keeps the ticks and open details of the other rows and focuses what replaced it.
  let leftAt = -1;
  let kept = null;
  const LEAVES = { starred: ['starred', 'false'], unreviewed: ['reviewed', 'true'], reviewed: ['reviewed', 'false'] };
  const leaveFilter = (elt, parameters) => {
    const show = byId('show-input');
    const [key, value] = (show && LEAVES[show.value]) || [];
    if (!key || parameters[key] !== value) return;
    const ids = rows().map((r) => r.dataset.id);
    leftAt = ids.indexOf(elt.id.split('-')[1]);
    htmx.trigger(document.body, 'niffler:reload');
  };

  const rowBoxes = () => Array.from(document.querySelectorAll('#findings-tbody .row-select'));

  let selected = 0;
  const syncSelection = () => {
    const boxes = rowBoxes();
    const ids = boxes.filter((b) => b.checked).map((b) => b.value);
    const all = byId('select-all');
    if (all) {
      all.checked = boxes.length > 0 && ids.length === boxes.length;
      all.indeterminate = ids.length > 0 && ids.length < boxes.length;
    }
    setValue('bulk-ids', ids.join(','));
    for (const n of document.querySelectorAll('[data-bulk-count]')) n.textContent = String(ids.length);
    const bar = byId('bulk-bar');
    if (bar) bar.hidden = ids.length === 0;
    if (ids.length !== selected) announce(`${ids.length} selected`);
    selected = ids.length;
  };

  const resultText = () => {
    const info = document.querySelector('.pagination-info');
    return info ? info.textContent.trim() : '';
  };
  let results = resultText();
  const announceResults = () => {
    const now = resultText();
    if (now !== results) announce(now);
    results = now;
  };

  const selectAll = (master) => {
    for (const b of rowBoxes()) b.checked = master.checked;
    syncSelection();
  };

  const bulkTier = (select) => {
    const apply = byId('bulk-apply');
    if (apply) apply.disabled = select.value === '';
  };

  const syncSortIndicators = () => {
    const key = byId('sort-input');
    const dir = byId('dir-input');
    if (!key || !dir) return;
    const asc = dir.value === 'asc';
    for (const btn of document.querySelectorAll('[data-action="sort"]')) {
      const active = btn.dataset.sort === key.value;
      const th = btn.closest('th');
      if (th) th.setAttribute('aria-sort', active ? (asc ? 'ascending' : 'descending') : 'none');
      const arrow = btn.querySelector('.sort-indicator');
      if (arrow) arrow.textContent = active ? (asc ? '\u2191' : '\u2193') : '';
    }
  };

  const firstScope = byId('scope-select') ? byId('scope-select').value : '';
  const syncScopedNav = () => {
    const scope = byId('scope-select');
    if (!scope || !scope.value) return;
    const banner = document.querySelector('.scope-banner');
    if (banner) banner.hidden = scope.value !== firstScope;
    const qs = new URLSearchParams({ scan: scope.value }).toString();
    for (const a of document.querySelectorAll('a[data-scoped-nav]')) {
      a.setAttribute('href', `${new URL(a.href).pathname}?${qs}`);
    }
  };

  const storedTheme = () => {
    try {
      const t = localStorage.getItem(THEME_KEY);
      return t === 'light' || t === 'dark' ? t : null;
    } catch (_) {
      return null;
    }
  };
  const applyTheme = (t) => document.documentElement.setAttribute('data-theme', t);
  const systemTheme = () => (LIGHT.matches ? 'light' : 'dark');

  const toggleTheme = () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (_) {
      // Not persisted when storage is blocked; the toggle still applies to this page.
    }
  };

  const autosubmit = (select) => {
    if (select.form) select.form.requestSubmit();
  };

  const actions = {
    'sort': { on: 'click', run: sort },
    'show': { on: 'click', run: show },
    'clear-filters': { on: 'click', run: clearFilters },
    'clear-export': { on: 'click', run: clearExport },
    'expand': { on: 'click', run: disclose },
    'host': { on: 'click', run: disclose },
    'copy': { on: 'click', run: copy },
    'theme': { on: 'click', run: toggleTheme },
    'select-row': { on: 'change', run: syncSelection },
    'select-all': { on: 'change', run: selectAll },
    'bulk-tier': { on: 'change', run: bulkTier },
    'autosubmit': { on: 'change', run: autosubmit },
  };

  const dispatch = (e) => {
    const el = e.target instanceof Element ? e.target.closest('[data-action]') : null;
    const action = el ? actions[el.dataset.action] : undefined;
    if (action && action.on === e.type) action.run(el, e);
  };
  // A click with a modifier opens a tab or window; htmx and the actions must not take it.
  document.addEventListener('click', (e) => {
    if (!(e.metaKey || e.ctrlKey || e.shiftKey) || !(e.target instanceof Element)) return;
    if (e.target.closest('a[hx-get], a[data-action]')) e.stopPropagation();
  }, true);
  document.addEventListener('click', dispatch);
  document.addEventListener('change', dispatch);
  document.addEventListener('input', (e) => {
    if (e.target instanceof Element && e.target.matches('.note-input')) editNote(e.target);
  });
  // Typing already searches. The change event on leaving the box would fetch once more and
  // replace the row under the very click that left it.
  const search = byId('filter-q');
  if (search) search.addEventListener('change', (e) => e.stopPropagation());

  document.addEventListener('htmx:configRequest', (e) => {
    const d = e.detail;
    if (!d.elt || d.elt.id !== 'findings-form') return;
    const ev = d.triggeringEvent ? d.triggeringEvent.type : '';
    if (ev !== 'niffler:reload') {
      d.parameters.page = '1';
      leftAt = -1;
    }
    if (ev === 'change' || ev === 'submit' || ev === 'niffler:refresh') {
      d.headers['X-Niffler-History'] = 'push';
    }
  });

  document.addEventListener('htmx:confirm', (e) => {
    const elt = e.detail.elt;
    if (!elt.hasAttribute('data-confirm-count')) return;
    e.preventDefault();
    const select = byId('bulk-triage-select');
    const option = select ? select.selectedOptions[0] : null;
    const tier = option ? option.textContent.trim() : '';
    const n = rowBoxes().filter((b) => b.checked).length;
    const question = `Set severity to ${tier} for ${plural(n, 'finding')}? The classifier verdict is kept and can be restored.`;
    if (confirm(question)) e.detail.issueRequest(true);
  });

  document.addEventListener('htmx:afterRequest', (e) => {
    const { elt, parameters } = e.detail.requestConfig;
    if (e.detail.successful) {
      if (elt.matches('.note-form')) noteSaved(elt, parameters.note);
      return;
    }
    if (elt.closest('#bulk-actions')) {
      fromBulk = false;
      // Disabled while the request ran, which took the focus away.
      if (unfocused()) elt.focus({ preventScroll: true });
    }
    if (!elt.matches('[data-action="expand"], [data-action="host"]')) return;
    const slot = e.detail.target;
    if (slot) slot.textContent = 'Failed to load. Use the arrow to retry.';
  });

  document.addEventListener('htmx:responseError', (e) => {
    const xhr = e.detail.xhr;
    const plain = (xhr.getResponseHeader('content-type') || '').startsWith('text/plain');
    let message = `Request failed (${xhr.status})`;
    if (xhr.status === 401) message = SESSION_MSG;
    else if (plain && xhr.responseText) message = xhr.responseText.slice(0, 300);
    toast(message);
    requestFailed(e.detail.elt);
  });
  document.addEventListener('htmx:sendError', (e) => {
    toast('Server unreachable');
    requestFailed(e.detail.elt);
  });
  document.addEventListener('htmx:timeout', (e) => {
    toast('Request timed out');
    requestFailed(e.detail.elt);
  });
  document.body.addEventListener('niffler:toast', (e) => toast(e.detail && e.detail.message));

  const focusReplacement = () => {
    const list = rows();
    const el = list[Math.min(leftAt, list.length - 1)] || byId(`show-${byId('show-input').value}`);
    leftAt = -1;
    if (el && unfocused()) el.focus({ preventScroll: true });
  };
  const idsOf = (selector) => Array.from(document.querySelectorAll(selector), (e) => e.closest('tr').dataset.id);
  const restoreTicks = () => {
    for (const b of rowBoxes()) if (kept.ticked.includes(b.value)) b.checked = true;
  };
  const reopenDetails = () => {
    const { open } = kept;
    kept = null;
    for (const row of rows()) if (open.includes(row.dataset.id)) disclose(row.querySelector('.expand-toggle'));
  };

  // htmx gives focus back to the control with the same id; these cases have none.
  let lostId = '';
  let fromBulk = false;
  const unfocused = () => !document.activeElement || document.activeElement === document.body;
  const SUBSTITUTES = { 'page-next': 'page-prev', 'page-prev': 'page-next', 'chip-clear': 'show-all' };
  const refocus = () => {
    const id = fromBulk ? 'select-all' : SUBSTITUTES[lostId];
    // Safari still names the hidden bulk button here and drops the focus a moment later.
    const lost = unfocused() || (fromBulk && document.activeElement.closest('#bulk-bar'));
    const el = id && lost ? byId(id) : null;
    if (el) el.focus({ preventScroll: true });
    fromBulk = false;
    lostId = '';
  };
  document.addEventListener('htmx:beforeRequest', (e) => {
    const { elt, xhr, requestConfig } = e.detail;
    if (elt.closest('#bulk-actions')) fromBulk = true;
    if (!elt.matches('.star-btn, .review-btn')) return;
    // On the request itself: a reload may have removed the button, whose events then go nowhere.
    xhr.addEventListener('loadend', () => {
      if (xhr.status >= 200 && xhr.status < 300) leaveFilter(elt, requestConfig.parameters);
    });
  });
  const intoTable = (e) => e.detail.target && e.detail.target.id === 'findings-tbody';
  document.addEventListener('htmx:beforeSwap', (e) => {
    if (!unfocused()) lostId = document.activeElement.id;
    if (!intoTable(e)) return;
    kept = leftAt < 0 ? null : {
      ticked: idsOf('.row-select:checked'),
      open: idsOf('.expand-toggle[aria-expanded="true"]'),
    };
  });
  document.addEventListener('htmx:afterSwap', (e) => {
    if (kept && intoTable(e)) restoreTicks();
  });

  // Fires once per element that was swapped in.
  document.addEventListener('htmx:afterSettle', (e) => {
    syncSortIndicators();
    syncSelection();
    syncScopedNav();
    restoreDrafts();
    if (intoTable(e)) {
      if (kept) reopenDetails();
      if (leftAt >= 0) focusReplacement();
      refocus();
    }
    announceResults();
  });

  const isTextEntry = (el) => {
    if (!(el instanceof Element)) return false;
    if (el.isContentEditable || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') return true;
    return el.tagName === 'INPUT' && TEXT_TYPES.has(el.type);
  };

  const rows = () => Array.from(document.querySelectorAll('#findings-tbody tr.findings-row'));
  const focusedRow = () => (document.activeElement ? document.activeElement.closest('tr.findings-row') : null);
  // Only j and k continue from where they last were; the other keys need a focused row.
  let lastRow = null;
  const currentRow = () => {
    const detail = document.activeElement ? document.activeElement.closest('tr.detail-row') : null;
    const row = focusedRow() || (detail && detail.previousElementSibling);
    if (row) return row;
    return lastRow && lastRow.isConnected ? lastRow : null;
  };
  const move = (delta) => {
    const list = rows();
    if (list.length === 0) return;
    const at = list.indexOf(currentRow());
    const next = at < 0 ? (delta > 0 ? 0 : list.length - 1) : Math.min(list.length - 1, Math.max(0, at + delta));
    lastRow = list[next];
    lastRow.focus();
    lastRow.scrollIntoView({ block: 'nearest' });
  };
  const clickIn = (selector) => (row) => {
    const target = row.querySelector(selector);
    if (target) target.click();
  };
  const keys = {
    j: () => move(1),
    k: () => move(-1),
    x: (row) => {
      const box = row.querySelector('.row-select');
      if (!box) return;
      box.checked = !box.checked;
      syncSelection();
    },
    e: clickIn('.expand-toggle'),
    s: clickIn('.star-btn'),
    u: clickIn('.review-btn'),
  };
  document.addEventListener('keydown', (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey || isTextEntry(e.target)) return;
    const handler = keys[e.key];
    if (!handler || !byId('findings-tbody')) return;
    if (e.key === 'j' || e.key === 'k') {
      e.preventDefault();
      handler();
      return;
    }
    const row = focusedRow();
    if (!row) return;
    e.preventDefault();
    handler(row);
  });

  // A page out of the back/forward cache keeps the scan picked before leaving it.
  window.addEventListener('pageshow', (e) => {
    const form = e.persisted ? document.querySelector('.scope-form') : null;
    if (form) form.reset();
  });

  window.addEventListener('storage', (e) => {
    if (e.key === THEME_KEY) applyTheme(storedTheme() || systemTheme());
  });
  LIGHT.addEventListener('change', () => {
    if (!storedTheme()) applyTheme(systemTheme());
  });

  syncSelection();
})();
