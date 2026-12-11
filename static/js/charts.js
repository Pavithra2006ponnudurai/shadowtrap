/* Dependency-free SVG charts (no CDN, no external requests). */
(function () {
  'use strict';
  var NS = 'http://www.w3.org/2000/svg';
  function s(tag, attrs, parent) {
    var n = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (parent) parent.appendChild(n);
    return n;
  }
  function niceMax(v) {
    if (v <= 4) return 4;
    var p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
  }

  /* opts: {labels:[], series:[{name,values,color,fill}], fmtLabel(i), fmtTip(i)} */
  function line(container, opts) {
    container.textContent = '';
    var W = Math.max(container.clientWidth, 320), H = 250, m = { l: 36, r: 12, t: 10, b: 26 };
    var svg = s('svg', { viewBox: '0 0 ' + W + ' ' + H, width: W, height: H }, container);
    var n = opts.labels.length, iw = W - m.l - m.r, ih = H - m.t - m.b;
    var max = niceMax(Math.max.apply(null, [1].concat.apply([], opts.series.map(function (x) { return x.values; }))));
    function X(i) { return m.l + (n === 1 ? iw / 2 : iw * i / (n - 1)); }
    function Y(v) { return m.t + ih - ih * v / max; }
    for (var t = 0; t <= 4; t++) {
      var y = m.t + ih * t / 4;
      s('line', { x1: m.l, x2: W - m.r, y1: y, y2: y, stroke: '#1a2740', 'stroke-width': 1 }, svg);
      var lab = s('text', { x: m.l - 6, y: y + 4, 'text-anchor': 'end', fill: '#6f84a3', 'font-size': 11 }, svg);
      lab.textContent = String(Math.round(max * (1 - t / 4)));
    }
    var every = Math.ceil(n / Math.max(2, Math.floor(iw / 90)));
    opts.labels.forEach(function (_l, i) {
      if (i % every !== 0) return;
      var tx = s('text', { x: X(i), y: H - 7, 'text-anchor': 'middle', fill: '#6f84a3', 'font-size': 11 }, svg);
      tx.textContent = opts.fmtLabel(i);
    });
    opts.series.forEach(function (sr) {
      var pts = sr.values.map(function (v, i) { return X(i) + ',' + Y(v); });
      if (sr.fill) s('polygon', { points: X(0) + ',' + Y(0) + ' ' + pts.join(' ') + ' ' + X(n - 1) + ',' + Y(0), fill: sr.color, opacity: 0.12 }, svg);
      s('polyline', { points: pts.join(' '), fill: 'none', stroke: sr.color, 'stroke-width': 2, 'stroke-linejoin': 'round' }, svg);
    });
    var guide = s('line', { y1: m.t, y2: m.t + ih, stroke: '#22d3ee', 'stroke-width': 1, opacity: 0 }, svg);
    var tip = document.createElement('div'); tip.className = 'tip'; tip.hidden = true; container.appendChild(tip);
    svg.addEventListener('mousemove', function (e) {
      var r = svg.getBoundingClientRect(), x = (e.clientX - r.left) * W / r.width;
      var i = Math.max(0, Math.min(n - 1, Math.round((x - m.l) / iw * (n - 1))));
      guide.setAttribute('x1', X(i)); guide.setAttribute('x2', X(i)); guide.setAttribute('opacity', 0.6);
      tip.textContent = opts.fmtTip(i); tip.hidden = false;
      tip.style.left = Math.min(X(i) * r.width / W + 12, r.width - tip.offsetWidth - 4) + 'px'; tip.style.top = '8px';
    });
    svg.addEventListener('mouseleave', function () { tip.hidden = true; guide.setAttribute('opacity', 0); });
  }

  /* data: [{label,value,color}] */
  function donut(container, data, centerLabel) {
    container.textContent = '';
    var total = data.reduce(function (a, d) { return a + d.value; }, 0);
    var R = 62, C = 2 * Math.PI * R, svg = s('svg', { viewBox: '0 0 160 160', width: 170, height: 170 }, container);
    s('circle', { cx: 80, cy: 80, r: R, fill: 'none', stroke: '#101a2c', 'stroke-width': 18 }, svg);
    var off = 0;
    if (total) data.forEach(function (d) {
      if (!d.value) return;
      var len = C * d.value / total;
      var c = s('circle', { cx: 80, cy: 80, r: R, fill: 'none', stroke: d.color, 'stroke-width': 18,
        'stroke-dasharray': len + ' ' + (C - len), 'stroke-dashoffset': -off, transform: 'rotate(-90 80 80)' }, svg);
      s('title', {}, c).textContent = d.label + ': ' + d.value;
      off += len;
    });
    var big = s('text', { x: 80, y: 82, 'text-anchor': 'middle', fill: '#dce7f5', 'font-size': 26, 'font-weight': 700 }, svg);
    big.textContent = String(total);
    var sm = s('text', { x: 80, y: 100, 'text-anchor': 'middle', fill: '#8296b0', 'font-size': 11 }, svg);
    sm.textContent = centerLabel || 'events';
    var legend = document.createElement('div'); legend.className = 'donut-legend';
    data.forEach(function (d) {
      var row = document.createElement('div');
      var sw = document.createElement('i'); sw.className = 'sw'; sw.style.background = d.color;
      var name = document.createElement('span'); name.textContent = d.label;
      var val = document.createElement('b'); val.textContent = String(d.value);
      row.appendChild(sw); row.appendChild(name); row.appendChild(val); legend.appendChild(row);
    });
    container.appendChild(legend);
  }
  window.ShadowCharts = { line: line, donut: donut };
})();
