/* Dashboard: pulls everything from the JSON API and refreshes every 5 seconds. */
(function () {
  'use strict';
  var range = '24h', last = null, timer;
  var COLORS = { LOW: '#34d399', MEDIUM: '#fbbf24', HIGH: '#fb923c', CRITICAL: '#f43f5e' };

  function setStat(key, val) {
    document.querySelectorAll('[data-stat="' + key + '"]').forEach(function (n) { n.textContent = String(val); });
  }
  function riskChip(level) { return ST.el('span', { 'class': 'risk risk-' + level.toLowerCase(), text: level }); }

  function drawTimeline(d) {
    var week = d.bucket_seconds > 3600;
    var box = document.getElementById('chart-timeline');
    ShadowCharts.line(box, {
      labels: d.labels,
      series: [{ name: 'All', values: d.total, color: '#22d3ee', fill: true }, { name: 'Severe', values: d.severe, color: '#f43f5e' }],
      fmtLabel: function (i) { var t = d.labels[i]; return week ? t.slice(5, 10) + ' ' + t.slice(11, 13) + 'h' : t.slice(11, 16); },
      fmtTip: function (i) { return ST.fmtTs(d.labels[i]) + ' UTC: ' + d.total[i] + ' events, ' + d.severe[i] + ' high or critical'; }
    });
  }

  function render(stats) {
    ['total', 'critical', 'high', 'medium', 'low', 'unique_ips', 'honeytokens', 'last_24h', 'avg_score'].forEach(function (k) { setStat(k, stats[k]); });
    var p = document.getElementById('posture');
    p.dataset.level = stats.posture.level;
    document.getElementById('posture-label').textContent = 'Threat posture: ' + stats.posture.label;
    document.getElementById('posture-text').textContent = stats.posture.text;
    ShadowCharts.donut(document.getElementById('chart-risk'), [
      { label: 'Critical', value: stats.critical, color: COLORS.CRITICAL }, { label: 'High', value: stats.high, color: COLORS.HIGH },
      { label: 'Medium', value: stats.medium, color: COLORS.MEDIUM }, { label: 'Low', value: stats.low, color: COLORS.LOW }]);
    document.getElementById('empty-banner').hidden = stats.total > 0;
    var tb = document.getElementById('token-banner');
    tb.hidden = !stats.token_alerts_24h;
    if (stats.token_alerts_24h) document.getElementById('token-banner-text').textContent =
      stats.token_alerts_24h + ' honeytoken trigger' + (stats.token_alerts_24h > 1 ? 's' : '') + ' in the last 24 hours. Someone used a value planted in a decoy.';
    ST.bars(document.getElementById('type-bars'), stats.types.map(function (t) { return { label: t.label, count: t.count }; }), 'label');
  }

  function renderRecent(rows) {
    var tb = document.querySelector('#recent-table tbody'); tb.textContent = '';
    if (!rows.length) { tb.appendChild(ST.el('tr', {}, [ST.el('td', { colspan: '5', 'class': 'empty', text: 'No suspicious activity recorded.' })])); return; }
    rows.forEach(function (e) {
      var id = ST.el('td', {}, [ST.el('a', { 'class': 'mono', href: '/incidents/' + e.id, text: ST.evtId(e.id) })]);
      if (e.is_simulated) { id.appendChild(document.createTextNode(' ')); id.appendChild(ST.el('span', { 'class': 'sim', text: 'SIM' })); }
      tb.appendChild(ST.el('tr', {}, [id,
        ST.el('td', { 'class': 'nowrap', text: ST.fmtTs(e.ts) }),
        ST.el('td', {}, [ST.el('a', { 'class': 'mono', href: '/profiles/' + encodeURIComponent(e.source_ip), text: e.source_ip })]),
        ST.el('td', { 'class': 'mono clip' }, [ST.el('span', { 'class': 'method', text: e.method }), ' ' + e.endpoint]),
        ST.el('td', { 'class': 'nowrap' }, [riskChip(e.risk_level), ST.el('span', { 'class': 'score', text: String(e.risk_score) })])]));
    });
  }

  function load() {
    return Promise.all([ST.api('/api/stats'), ST.api('/api/timeline?range=' + range), ST.api('/api/top-endpoints'),
      ST.api('/api/recent?limit=8&suspicious=1')]).then(function (r) {
      render(r[0]); drawTimeline(r[1]); last = r[1];
      ST.bars(document.getElementById('top-endpoints'), r[2], 'endpoint', true); renderRecent(r[3]);
      document.getElementById('live-dot').className = 'live-dot ok';
      document.getElementById('updated').textContent = 'Live, updated ' + new Date().toLocaleTimeString();
    }).catch(function () {
      document.getElementById('live-dot').className = 'live-dot';
      document.getElementById('updated').textContent = 'Connection lost, retrying';
    });
  }

  document.querySelectorAll('[data-range]').forEach(function (b) {
    b.addEventListener('click', function () {
      range = b.dataset.range;
      document.querySelectorAll('[data-range]').forEach(function (x) { x.classList.toggle('on', x === b); });
      load();
    });
  });
  var rz; window.addEventListener('resize', function () { clearTimeout(rz); rz = setTimeout(function () { if (last) drawTimeline(last); }, 150); });
  load(); timer = setInterval(load, 5000);
})();
