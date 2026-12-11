/* SHADOWTRAP common behaviour: API helper, alerts panel, toasts, button actions.
   All dynamic text is inserted with textContent, never innerHTML (events contain attacker-controlled data). */
(function () {
  'use strict';
  var ST = window.ST = window.ST || {};
  var csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

  ST.el = function (tag, attrs, children) {
    var n = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'class') n.className = attrs[k];
      else if (k === 'text') n.textContent = attrs[k];
      else n.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return n;
  };
  ST.fmtTs = function (iso) { return iso ? iso.replace('T', ' ').replace('Z', '') : '-'; };
  ST.evtId = function (n) { return 'EVT-' + String(n).padStart(6, '0'); };

  ST.api = function (url, opts) {
    opts = opts || {};
    var headers = { 'X-CSRF-Token': csrf };
    if (opts.body) headers['Content-Type'] = 'application/json';
    return fetch(url, { method: opts.method || 'GET', headers: headers, credentials: 'same-origin',
      cache: 'no-store', body: opts.body ? JSON.stringify(opts.body) : undefined })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status)); return d; }); });
  };

  ST.toast = function (msg, kind) {
    var t = ST.el('div', { 'class': 'toast ' + (kind || ''), text: msg });
    document.getElementById('toasts').appendChild(t);
    setTimeout(function () { t.remove(); }, 4200);
  };

  /* bars sized via CSSOM (inline style attributes are blocked by the CSP) */
  ST.applyWidths = function (root) {
    (root || document).querySelectorAll('[data-w]').forEach(function (n) { n.style.width = n.getAttribute('data-w') + '%'; });
  };
  ST.bars = function (container, rows, labelKey, mono) {
    container.textContent = '';
    var max = Math.max.apply(null, rows.map(function (r) { return r.count; }).concat([1]));
    if (!rows.length) { container.appendChild(ST.el('div', { 'class': 'empty', text: 'No data yet.' })); return; }
    rows.forEach(function (r) {
      var fill = ST.el('i', { 'data-w': String(Math.round(r.count / max * 100)) });
      container.appendChild(ST.el('div', { 'class': 'bar-row' }, [
        ST.el('span', { 'class': 'bar-l' + (mono ? ' mono' : ''), title: r[labelKey], text: r[labelKey] }),
        ST.el('span', { 'class': 'bar-t' }, [fill]),
        ST.el('span', { 'class': 'bar-n', text: String(r.count) })]));
    });
    ST.applyWidths(container);
  };

  /* ---- alerts ---- */
  var panel = document.getElementById('alert-panel');
  var list = document.getElementById('alert-list');
  var countEl = document.getElementById('alert-count');
  var lastSeen = null;

  function renderAlerts(data) {
    countEl.textContent = data.unread;
    countEl.hidden = !data.unread;
    list.textContent = '';
    if (!data.alerts.length) { list.appendChild(ST.el('li', { 'class': 'empty', text: 'No alerts.' })); }
    data.alerts.forEach(function (a) {
      var meta = ST.el('div', { 'class': 'al-meta' }, [ST.el('span', { text: ST.fmtTs(a.ts) + ' UTC' })]);
      if (a.event_id) meta.appendChild(ST.el('a', { href: '/incidents/' + a.event_id, text: ST.evtId(a.event_id) }));
      if (!a.acknowledged) {
        var b = ST.el('button', { type: 'button', 'data-action': 'ack', 'data-id': a.id, text: 'Mark read' });
        meta.appendChild(b);
      }
      list.appendChild(ST.el('li', { 'class': 'al sev-' + a.severity + (a.acknowledged ? ' read' : '') }, [
        ST.el('div', { text: (a.is_simulated ? '[SIM] ' : '') + a.message }), meta]));
    });
    var newest = data.alerts.length ? data.alerts[0].id : 0;
    if (lastSeen !== null && newest > lastSeen) {
      data.alerts.filter(function (a) { return a.id > lastSeen && !a.acknowledged; }).slice(0, 3)
        .forEach(function (a) { ST.toast(a.message, 'alert'); });
    }
    lastSeen = Math.max(lastSeen || 0, newest);
  }
  ST.refreshAlerts = function () { return ST.api('/api/alerts').then(renderAlerts).catch(function () {}); };
  ST.refreshAlerts();
  setInterval(ST.refreshAlerts, 8000);

  /* ---- actions (event delegation; no inline handlers because of the CSP) ---- */
  function busy(btn, on) { if (btn) btn.disabled = on; }
  var actions = {
    'nav-toggle': function () { document.getElementById('side').classList.toggle('open'); },
    'alerts-toggle': function (btn) {
      panel.hidden = !panel.hidden; btn.setAttribute('aria-expanded', String(!panel.hidden));
      if (!panel.hidden) ST.refreshAlerts();
    },
    'ack': function (btn) { return ST.api('/api/alerts/' + btn.dataset.id + '/ack', { method: 'POST' }).then(ST.refreshAlerts); },
    'ack-all': function () { return ST.api('/api/alerts/ack-all', { method: 'POST' }).then(ST.refreshAlerts); },
    'toggle-honeypot': function (btn) {
      return ST.api('/api/honeypots/' + btn.dataset.id + '/toggle', { method: 'POST' }).then(function (d) {
        btn.classList.toggle('on', d.enabled); btn.setAttribute('aria-checked', String(d.enabled));
        ST.toast('Decoy ' + (d.enabled ? 'enabled' : 'disabled'));
      });
    },
    'test-endpoint': function (btn) {
      return fetch(btn.dataset.path, { cache: 'no-store' }).then(function () {
        ST.toast('Test request sent to ' + btn.dataset.path + '. Event recorded.');
        setTimeout(function () { location.reload(); }, 900);
      });
    },
    'test-token': function (btn) {
      return fetch(btn.dataset.path, { cache: 'no-store', headers: { 'Authorization': 'Bearer ' + btn.dataset.value } }).then(function () {
        ST.toast('Demo token ' + btn.dataset.id + ' presented to ' + btn.dataset.path + '.', 'alert');
        setTimeout(function () { location.reload(); }, 900);
      });
    },
    'toggle-sim': function () {
      var on = document.querySelector('[data-action="toggle-sim"]').classList.contains('on');
      return ST.api('/api/settings', { method: 'POST', body: { show_simulated: !on } }).then(function () { location.reload(); });
    },
    'load-demo': function () {
      return ST.api('/api/demo/load', { method: 'POST' }).then(function (d) {
        ST.toast('Loaded ' + d.created + ' simulated events.'); setTimeout(function () { location.href = '/'; }, 700);
      });
    },
    'clear-demo': function () {
      return ST.api('/api/demo/clear', { method: 'POST' }).then(function (d) {
        ST.toast('Removed ' + d.removed + ' simulated events.'); setTimeout(function () { location.reload(); }, 700);
      });
    },
    'clear-all': function () {
      var typed = window.prompt('This permanently deletes ALL events and alerts.\nType DELETE to confirm:');
      if (typed !== 'DELETE') return;
      return ST.api('/api/events/clear', { method: 'POST', body: { confirm: typed } }).then(function (d) {
        ST.toast('Deleted ' + d.removed + ' events.'); setTimeout(function () { location.reload(); }, 700);
      });
    }
  };
  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest('[data-action]');
    if (!btn || !actions[btn.dataset.action]) return;
    ev.preventDefault();
    busy(btn, true);
    Promise.resolve(actions[btn.dataset.action](btn))
      .catch(function (e) { ST.toast(e.message || 'Request failed', 'err'); })
      .then(function () { busy(btn, false); });
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { panel.hidden = true; } });
  ST.applyWidths();
})();
