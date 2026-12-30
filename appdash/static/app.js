/* AppDash front end: no dependencies, hand-drawn SVG charts. */
(function () {
  "use strict";

  // ── state ──────────────────────────────────────────────────────────────────
  var S = { range: localStorage.getItem("appdash-range") || "24h", data: null, timer: null, lastOk: 0 };
  var root = document.documentElement;
  var view = document.getElementById("view");
  var SLOTS = ["--s1", "--s2", "--s3", "--s4", "--s5", "--s6", "--s7", "--s8"];

  function css(v) { return getComputedStyle(root).getPropertyValue(v).trim(); }
  function slot(i) { return "var(" + SLOTS[i % SLOTS.length] + ")"; }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function h(html) { var t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstChild; }

  // ── formatting ─────────────────────────────────────────────────────────────
  function compact(n) {
    if (n == null || isNaN(n)) return "–";
    var a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(1).replace(/\.0$/, "") + "B";
    if (a >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, "") + "M";
    if (a >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, "") + "K";
    if (a >= 1000) return Math.round(n).toLocaleString("en-US");
    if (a > 0 && a < 10 && n % 1) return n.toFixed(1);
    return String(Math.round(n));
  }
  function bytes(n, perSec) {
    if (n == null || isNaN(n)) return "–";
    var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
    while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)) + " " + u[i] + (perSec ? "/s" : "");
  }
  function pct(n, d) { return n == null ? "–" : n.toFixed(d == null ? 0 : d) + "%"; }
  function ms(n) { return n == null ? "–" : n >= 1000 ? (n / 1000).toFixed(1) + " s" : Math.round(n) + " ms"; }
  function dur(s) {
    if (s == null) return "–";
    var d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? d + "d " + hh + "h" : hh ? hh + "h " + m + "m" : m + "m";
  }
  function ago(ts) {
    var s = Date.now() / 1000 - ts;
    if (s < 90) return "just now";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 86400) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " d ago";
  }
  var fmtTime = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
  var fmtDay = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });
  var fmtDayTime = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  var fmtWeekday = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short" });
  function xLabel(t, span) {
    if (typeof t === "string") return fmtDay.format(new Date(t + "T12:00:00"));
    var d = new Date(t * 1000);
    return span > 2 * 86400 ? fmtDay.format(d) : fmtTime.format(d);
  }
  function xTitle(t, unit) {
    if (typeof t === "string") return fmtWeekday.format(new Date(t + "T12:00:00"));
    var d = new Date(t * 1000);
    if (unit === "hour") return fmtDayTime.format(d) + " – " + fmtTime.format(new Date((t + 3600) * 1000));
    return fmtDayTime.format(d);
  }
  var FLAGS = {};
  var regionNames = (function () { try { return new Intl.DisplayNames(undefined, { type: "region" }); } catch (e) { return null; } })();
  function country(cc) { try { return regionNames ? regionNames.of(cc) : cc; } catch (e) { return cc; } }

  // ── icons (status always ships with a glyph + label) ───────────────────────
  var ICON = {
    ok: '<svg viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="5.5" fill="currentColor"/><path d="M3.4 6.2l1.7 1.6 3.4-3.6" stroke="var(--surface)" stroke-width="1.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    bad: '<svg viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="5.5" fill="currentColor"/><path d="M4 4l4 4M8 4l-4 4" stroke="var(--surface)" stroke-width="1.5" stroke-linecap="round"/></svg>',
    warn: '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M6 .8l5.4 10H.6z" fill="currentColor"/><path d="M6 4.4v3M6 9v.1" stroke="var(--surface)" stroke-width="1.4" stroke-linecap="round"/></svg>',
    none: '<svg viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="4.8" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>'
  };
  function status(kind, label) { return '<span class="status ' + kind + '">' + ICON[kind] + esc(label) + "</span>"; }

  function appStatus(a) {
    var running = a.containers.filter(function (c) { return c.state === "running"; }).length;
    var hl = a.health && a.health.last;
    if (a.has_health && hl) {
      if (hl.ok) return ["ok", "Up · " + ms(hl.ms)];
      return ["bad", "Down" + (hl.code ? " · HTTP " + hl.code : "")];
    }
    if (a.containers.length && !running) return ["bad", "Not running"];
    if (a.has_health) return ["none", "Waiting for first check"];
    return ["none", "No health check"];
  }

  // ── charts ────────────────────────────────────────────────────────────────
  function niceMax(v) {
    if (!(v > 0)) return 1;
    var p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
    var n = f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10;
    return n * p;
  }

  var observed = new WeakMap();
  var ro = new ResizeObserver(function (entries) {
    entries.forEach(function (e) { var spec = observed.get(e.target); if (spec) draw(e.target, spec); });
  });

  // spec: {x:[...], series:[{name,color,values}], kind:"line"|"area"|"bar"|"stack", fmt, yMax, unit, span}
  function chart(el, spec) {
    observed.set(el, spec);
    ro.observe(el);
    draw(el, spec);
  }

  function draw(el, spec) {
    var W = el.clientWidth, H = el.clientHeight || 180;
    if (!W) return;
    var m = { l: 46, r: 8, t: 8, b: 22 };
    var pw = W - m.l - m.r, ph = H - m.t - m.b;
    var x = spec.x, n = x.length, kind = spec.kind || "line";
    var fmt = spec.fmt || compact;
    var max = 0, any = false;
    for (var i = 0; i < n; i++) {
      var stackSum = 0;
      spec.series.forEach(function (s) {
        var v = s.values[i];
        if (v != null) { any = true; if (kind === "stack") stackSum += v; else if (v > max) max = v; }
      });
      if (stackSum > max) max = stackSum;
    }
    var ymax = spec.yMax || niceMax(max * 1.08);
    if (!spec.yMax && !spec.fmt && ymax < 100) ymax = Math.max(4, Math.ceil(ymax / 4) * 4); // counts: whole-number ticks
    var svg = ['<svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="' + esc(spec.label || "") + '">'];
    // grid + y ticks
    svg.push('<g class="grid">');
    for (var k = 0; k <= 4; k++) {
      var yv = (ymax * k) / 4, yy = m.t + ph - (ph * k) / 4;
      if (k > 0) svg.push('<line x1="' + m.l + '" x2="' + (W - m.r) + '" y1="' + yy + '" y2="' + yy + '"/>');
      if (any || k === 0) svg.push('<text class="tick" x="' + (m.l - 8) + '" y="' + (yy + 4) + '" text-anchor="end">' + esc(any ? fmt(yv, true) : "") + "</text>");
    }
    svg.push("</g>");
    svg.push('<line class="base" x1="' + m.l + '" x2="' + (W - m.r) + '" y1="' + (m.t + ph) + '" y2="' + (m.t + ph) + '"/>');
    if (!any) {
      svg.push('<text class="empty" x="' + (m.l + pw / 2) + '" y="' + (m.t + ph / 2) + '" text-anchor="middle">No data yet</text>');
    }
    var bar = kind === "bar" || kind === "stack";
    var step = bar ? pw / Math.max(n, 1) : pw / Math.max(n - 1, 1);
    function X(i) { return bar ? m.l + step * i + step / 2 : m.l + step * i; }
    function Y(v) { return m.t + ph - (ph * Math.min(v, ymax)) / ymax; }

    // x labels: ~6, never colliding
    var every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(pw / 80))));
    for (var j = 0; j < n; j += every) {
      svg.push('<text class="tick" x="' + X(j) + '" y="' + (H - 6) + '" text-anchor="middle">' + esc(xLabel(x[j], spec.span)) + "</text>");
    }

    if (bar && any) {
      var bw = Math.max(2, Math.min(28, step - 2));
      for (var b = 0; b < n; b++) {
        var acc = 0;
        var segs = kind === "stack" ? spec.series : [spec.series[0]];
        segs.forEach(function (s, si) {
          var v = s.values[b] || 0;
          if (!v) return;
          var y0 = Y(acc), y1 = Y(acc + v);
          var hgt = Math.max(1, y0 - y1 - (acc > 0 ? 2 : 0)); // 2px surface gap between stacked segments
          var top = y0 - (acc > 0 ? 2 : 0) - hgt;
          var isTop = si === segs.length - 1 || !segs.slice(si + 1).some(function (t) { return t.values[b]; });
          var r = isTop ? Math.min(4, bw / 2, hgt) : 0;
          svg.push('<path fill="' + s.color + '" d="' + roundTop(X(b) - bw / 2, top, bw, hgt, r) + '"/>');
          acc += v;
        });
      }
    } else if (any) {
      spec.series.forEach(function (s) {
        var d = "", started = false, area = "";
        for (var i2 = 0; i2 < n; i2++) {
          var v = s.values[i2];
          if (v == null) { started = false; continue; }
          d += (started ? "L" : "M") + X(i2).toFixed(1) + " " + Y(v).toFixed(1);
          started = true;
        }
        if (kind === "area" && spec.series.length === 1) {
          var pts = [];
          for (var i3 = 0; i3 < n; i3++) if (s.values[i3] != null) pts.push([X(i3), Y(s.values[i3])]);
          if (pts.length) {
            area = "M" + pts[0][0] + " " + (m.t + ph) + pts.map(function (p) { return "L" + p[0].toFixed(1) + " " + p[1].toFixed(1); }).join("") + "L" + pts[pts.length - 1][0] + " " + (m.t + ph) + "Z";
            svg.push('<path d="' + area + '" fill="' + s.color + '" opacity="0.12"/>');
          }
        }
        svg.push('<path d="' + d + '" fill="none" stroke="' + s.color + '" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>');
      });
    }
    if (spec.ref != null && spec.ref <= ymax) {
      svg.push('<line x1="' + m.l + '" x2="' + (W - m.r) + '" y1="' + Y(spec.ref) + '" y2="' + Y(spec.ref) + '" stroke="var(--ink-3)" stroke-dasharray="4 4"/>');
      svg.push('<text class="tick" x="' + (W - m.r) + '" y="' + (Y(spec.ref) - 5) + '" text-anchor="end">' + esc(spec.refLabel || "") + "</text>");
    }
    svg.push('<g class="hover"></g><rect x="' + m.l + '" y="' + m.t + '" width="' + pw + '" height="' + ph + '" fill="transparent"/>');
    svg.push("</svg>");
    el.innerHTML = svg.join("");
    if (!any) return;

    // hover: crosshair + tooltip
    var s = el.querySelector("svg"), hov = s.querySelector(".hover"), hit = s.querySelector("rect");
    var tip = document.createElement("div");
    tip.className = "tip"; tip.hidden = true; el.appendChild(tip);
    function move(ev) {
      var r = s.getBoundingClientRect();
      var px = (ev.clientX - r.left) * (W / r.width);
      var i = bar ? Math.floor((px - m.l) / step) : Math.round((px - m.l) / step);
      i = Math.max(0, Math.min(n - 1, i));
      var parts = ['<line class="cross" x1="' + X(i) + '" x2="' + X(i) + '" y1="' + m.t + '" y2="' + (m.t + ph) + '"/>'];
      if (!bar) spec.series.forEach(function (se) {
        var v = se.values[i];
        if (v != null) parts.push('<circle cx="' + X(i) + '" cy="' + Y(v) + '" r="4" fill="' + se.color + '" stroke="var(--surface)" stroke-width="2"/>');
      });
      hov.innerHTML = parts.join("");
      var rows = spec.series.map(function (se) {
        return '<div class="r"><i style="background:' + se.color + '"></i>' + esc(se.name) + "<b>" + esc(se.values[i] == null ? "–" : (spec.tipFmt || fmt)(se.values[i])) + "</b></div>";
      });
      if (kind === "stack" && spec.series.length > 1) {
        var tot = spec.series.reduce(function (a, se) { return a + (se.values[i] || 0); }, 0);
        rows.push('<div class="r" style="border-top:1px solid var(--line);margin-top:3px;padding-top:3px">Total<b>' + esc((spec.tipFmt || fmt)(tot)) + "</b></div>");
      }
      tip.innerHTML = '<div class="t">' + esc(xTitle(x[i], spec.unit)) + "</div>" + rows.join("");
      tip.hidden = false;
      var left = (X(i) / W) * r.width + 12;
      if (left + tip.offsetWidth > r.width) left = (X(i) / W) * r.width - tip.offsetWidth - 12;
      tip.style.left = Math.max(0, left) + "px";
      tip.style.top = "4px";
    }
    hit.addEventListener("mousemove", move);
    hit.addEventListener("mouseleave", function () { tip.hidden = true; hov.innerHTML = ""; });
  }

  function roundTop(x, y, w, hgt, r) {
    if (!r) return "M" + x + " " + y + "h" + w + "v" + hgt + "h" + -w + "Z";
    return "M" + x + " " + (y + hgt) + "V" + (y + r) + "Q" + x + " " + y + " " + (x + r) + " " + y +
      "H" + (x + w - r) + "Q" + (x + w) + " " + y + " " + (x + w) + " " + (y + r) + "V" + (y + hgt) + "Z";
  }

  function spark(values, color, opts) {
    opts = opts || {};
    var n = values.length, W = 100, H = 30;
    var max = opts.max || Math.max.apply(null, values.map(function (v) { return v || 0; }).concat([1]));
    if (!n) return '<svg class="spark"></svg>';
    if (opts.bars) {
      var bw = W / n;
      return '<svg class="spark" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" aria-hidden="true">' +
        values.map(function (v, i) {
          var hh = v ? Math.max(1.5, (H - 2) * v / max) : 0.8;
          return '<rect x="' + (i * bw + 0.4) + '" y="' + (H - hh) + '" width="' + Math.max(0.6, bw - 0.8) + '" height="' + hh + '" rx="0.6" fill="' + (v ? color : "var(--muted-fill)") + '"/>';
        }).join("") + "</svg>";
    }
    var d = values.map(function (v, i) {
      return (i ? "L" : "M") + (i * W / Math.max(n - 1, 1)).toFixed(1) + " " + (H - 2 - (H - 4) * (v || 0) / max).toFixed(1);
    }).join("");
    return '<svg class="spark" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" aria-hidden="true"><path d="' + d +
      '" fill="none" stroke="' + color + '" stroke-width="1.5" vector-effect="non-scaling-stroke" stroke-linejoin="round"/></svg>';
  }

  function legend(series, square) {
    if (series.length < 2) return "";
    return '<div class="legend">' + series.map(function (s) {
      return '<span><i class="' + (square ? "sq" : "") + '" style="background:' + s.color + '"></i>' + esc(s.name) + "</span>";
    }).join("") + "</div>";
  }

  function chartPanel(title, now, series, spec, square) {
    var el = h('<section class="panel chart"><header><h3>' + esc(title) + '</h3><span class="now">' + esc(now || "") + "</span></header>" +
      legend(series, square) + '<div class="plot"></div></section>');
    spec.series = series;
    spec.label = title;
    requestAnimationFrame(function () { chart(el.querySelector(".plot"), spec); });
    return el;
  }

  function meter(p) {
    var cls = p >= 90 ? "bad" : p >= 75 ? "warn" : "";
    return '<div class="meter ' + cls + '"><i style="width:' + Math.min(100, Math.max(0, p)).toFixed(1) + '%"></i></div>';
  }

  function tile(label, value, sub, extra) {
    return '<div class="panel tile"><div class="label">' + esc(label) + '</div><div class="value">' + value + '</div><div class="sub">' + (sub || "") + "</div>" + (extra || "") + "</div>";
  }

  // ── data ──────────────────────────────────────────────────────────────────
  function get(url) {
    return fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (r) {
      if (r.status === 401) { location.href = "/login"; throw new Error("login"); }
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    });
  }

  function setLive(ok) {
    var el = document.getElementById("live");
    if (ok) S.lastOk = Date.now();
    var stale = Date.now() - S.lastOk > 90000;
    el.classList.toggle("stale", stale);
    el.querySelector("span").textContent = stale ? "Reconnecting…" : "Live";
  }

  // ── overview ──────────────────────────────────────────────────────────────
  function renderOverview(d) {
    var sv = d.server, now = sv.now || {};
    var frag = document.createDocumentFragment();

    var errs = Object.keys(d.errors || {});
    if (errs.length) frag.appendChild(h('<div class="alert">' + ICON.warn.replace("<svg", '<svg style="width:12px;height:12px;color:var(--warn-ink);vertical-align:-1px"') + " Collector problem: " +
      errs.map(function (k) { return "<b>" + esc(k) + "</b> " + esc(d.errors[k]); }).join(" · ") + "</div>"));

    frag.appendChild(h("<h2>Server <small>" + (sv.uptime ? "up " + dur(sv.uptime) : "") + (sv.ncpu ? " · " + sv.ncpu + " vCPU" : "") + "</small></h2>"));
    var ser = sv.series;
    var col = function (k) { return ser.map(function (r) { return r[k]; }); };
    var memP = now.mem_total ? 100 * now.mem_used / now.mem_total : null;
    var swapP = now.swap_total ? 100 * now.swap_used / now.swap_total : null;
    var diskP = now.disk_total ? 100 * now.disk_used / now.disk_total : null;
    var tiles = h('<div class="tiles"></div>');
    tiles.innerHTML =
      tile("CPU", pct(now.cpu), "load " + (now.load1 != null ? now.load1.toFixed(2) + " · " + now.load5.toFixed(2) + " · " + now.load15.toFixed(2) : "–"), now.cpu != null ? meter(now.cpu) : "") +
      tile("Memory", now.mem_used != null ? bytes(now.mem_used) : "–", now.mem_total ? "of " + bytes(now.mem_total) + " · " + pct(memP) : "", memP != null ? meter(memP) : "") +
      tile("Swap", now.swap_used != null ? bytes(now.swap_used) : "–", now.swap_total ? "of " + bytes(now.swap_total) + " · " + pct(swapP) : "", swapP != null ? meter(swapP) : "") +
      tile("Disk", now.disk_used != null ? bytes(now.disk_used) : "–", now.disk_total ? "of " + bytes(now.disk_total) + " · " + pct(diskP) : "", diskP != null ? meter(diskP) : "") +
      tile("Nginx", now.ngx_active != null ? compact(now.ngx_active) + "<small>connections</small>" : "–", now.ngx_rps != null ? compact(now.ngx_rps * 60) + " requests/min" : "", spark(col("rps"), "var(--s1)")) +
      tile("Network", now.net_rx != null ? bytes(now.net_rx, true) : "–", now.net_tx != null ? "in · " + bytes(now.net_tx, true) + " out" : "", spark(col("rx"), "var(--s1)"));
    frag.appendChild(tiles);

    var xs = ser.map(function (r) { return r.t; });
    var span = { "24h": 86400, "7d": 604800, "30d": 2592000 }[d.range];
    var charts = h('<div class="charts" style="margin-top:10px"></div>');
    charts.appendChild(chartPanel("CPU usage", now.cpu != null ? pct(now.cpu) + " now" : "",
      [{ name: "CPU", color: "var(--s1)", values: col("cpu") }],
      { x: xs, kind: "area", yMax: 100, fmt: function (v) { return Math.round(v) + "%"; }, tipFmt: function (v) { return v.toFixed(1) + "%"; }, span: span }));
    charts.appendChild(chartPanel("Memory used", memP != null ? bytes(now.mem_used) + " now" : "",
      [{ name: "Memory", color: "var(--s1)", values: col("mem") }],
      { x: xs, kind: "area", yMax: now.mem_total || undefined, fmt: function (v) { return bytes(v); }, span: span }));
    var rpm = sv.rpm || [];
    var rpmX = [], rpmV = [], base = Math.floor(Date.now() / 60000) * 60 - 59 * 60, byTs = {};
    rpm.forEach(function (r) { byTs[r.ts] = r.r; });
    for (var i = 0; i < 60; i++) { rpmX.push(base + i * 60); rpmV.push(byTs[base + i * 60] || 0); }
    charts.appendChild(chartPanel("Web requests per minute", "last hour, all sites",
      [{ name: "Requests", color: "var(--s1)", values: rpmV }],
      { x: rpmX, kind: "bar", span: 3600 }));
    charts.appendChild(chartPanel("Network", "",
      [{ name: "In", color: "var(--s1)", values: col("rx") }, { name: "Out", color: "var(--s2)", values: col("tx") }],
      { x: xs, kind: "line", fmt: function (v) { return bytes(v, true); }, span: span }));
    frag.appendChild(charts);

    // apps
    var rangeName = { "24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days" }[d.range];
    frag.appendChild(h("<h2>Apps <small>" + esc(rangeName) + "</small></h2>"));
    var apps = h('<div class="apps"></div>');
    d.apps.forEach(function (a) {
      var st = appStatus(a), t = a.traffic, u = a.usage;
      var running = a.containers.filter(function (c) { return c.state === "running"; });
      var mem = running.reduce(function (s, c) { return s + (c.mem || 0); }, 0);
      var cpu = running.reduce(function (s, c) { return s + (c.cpu || 0); }, 0);
      var errRate = t.requests ? 100 * t.s5 / t.requests : 0;
      var human = t.requests ? 100 * (t.requests - t.bots - t.susp) / t.requests : null;
      var up = a.health && a.health.uptime != null ? pct(100 * a.health.uptime, a.health.uptime < 1 ? 2 : 0) + " uptime" : "";
      var card = h('<button class="app" type="button"></button>');
      card.innerHTML =
        '<div class="head"><span class="dot" style="background:' + slot(a.slot) + '"></span><span class="name">' + esc(a.name) + "</span>" +
        '<span class="host">' + esc(a.hosts[0] || "") + "</span></div>" +
        '<div style="margin-top:6px">' + status(st[0], st[1]) + "</div>" +
        '<div class="kpis"><div><b>' + compact(t.visitors) + "</b>visitors</div><div><b>" + compact(t.pageviews) + "</b>page views</div>" +
        (u.configured ? "<div><b>" + compact(u.used) + "</b>used it</div>" : "<div><b>" + compact(t.requests) + "</b>requests (all)</div>") + "</div>" +
        spark(a.spark, slot(a.slot), { bars: true }) +
        '<div class="foot">' +
        (running.length || a.containers.length ? "<span>" + running.length + "/" + a.containers.length + " container" + (a.containers.length === 1 ? "" : "s") + " · " + pct(cpu, 1) + " CPU · " + bytes(mem) + "</span>" : "<span>No containers</span>") +
        (up ? "<span>" + up + "</span>" : "") +
        (human != null ? "<span>" + pct(human) + " of requests from people</span>" : "") +
        (u.referred ? "<span>" + compact(u.referred) + " via links</span>" : "") +
        (a.feedback && a.feedback.people ? "<span>Feedback: " + a.feedback.answers.map(function (x) { return compact(x.n) + " " + esc(x.label.toLowerCase()); }).join(" · ") + "</span>" : "") +
        (t.s5 ? "<span>" + pct(errRate, 1) + " 5xx</span>" : "") +
        (t.p95 != null ? "<span>p95 ≤ " + ms(t.p95) + "</span>" : "") +
        "</div>";
      card.addEventListener("click", function () { location.hash = "#/app/" + encodeURIComponent(a.id); });
      apps.appendChild(card);
    });
    frag.appendChild(apps);
    if (d.other && d.other.requests) {
      frag.appendChild(h('<p class="note">' + compact(d.other.requests) + (d.other.requests === 1 ? " request" : " requests") + " in this period were for hostnames that belong to no app (scanners, direct IP hits); nginx refuses those.</p>"));
    }
    frag.appendChild(h('<p class="note">Visitors and page views count people only: crawlers (bots that say so) and suspicious traffic (scanners, scripts posing as browsers) are left out. Requests include everything. Visitors are counted per day without cookies, from a hash of IP address and browser with a salt that is replaced every day. "Used it" counts people who did something in the app (see Usage on each app\'s page). The bars show page views per hour over the last 24 hours.</p>'));

    // containers
    frag.appendChild(h("<h2>Containers <small>" + d.containers.length + " total</small></h2>"));
    var rows = d.containers.map(function (c) {
      var st = c.state === "running" ? status("ok", "Running") : c.state === "restarting" ? status("warn", "Restarting") : status("bad", c.state.charAt(0).toUpperCase() + c.state.slice(1));
      return "<tr><td><b>" + esc(c.name) + '</b><div class="mono">' + esc(c.image) + "</div></td><td>" + esc(c.project || "–") + "</td><td>" + st +
        '<div class="mono">' + esc(c.status) + '</div></td><td class="n">' + (c.cpu != null ? pct(c.cpu, 1) : "–") + '</td><td class="n">' + (c.mem != null ? bytes(c.mem) : "–") +
        (c.mem_limit && c.mem_limit < 1e12 ? ' <span class="mono">/ ' + bytes(c.mem_limit) + "</span>" : "") + '</td><td class="mono">' + esc((c.ports || []).join(", ")) + "</td></tr>";
    }).join("");
    frag.appendChild(h('<div class="panel tablewrap"><table><thead><tr><th>Container</th><th>Project</th><th>State</th><th class="n">CPU</th><th class="n">Memory</th><th>Ports</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="6" class="mono">No containers found.</td></tr>') + "</tbody></table></div>"));

    view.replaceChildren(frag);
  }

  // ── app detail ────────────────────────────────────────────────────────────
  function topList(title, rows, fmtKey) {
    var max = rows.reduce(function (m, r) { return Math.max(m, r.n); }, 0) || 1;
    return '<section class="panel list"><h3>' + esc(title) + "</h3>" + (rows.length ? "<ol>" + rows.map(function (r) {
      return '<li title="' + esc(r.k) + '"><i class="bar" style="width:' + (100 * r.n / max).toFixed(1) + '%"></i><span>' + esc(fmtKey ? fmtKey(r.k) : r.k) + "</span><b>" + compact(r.n) + "</b></li>";
    }).join("") + "</ol>" : '<div class="none">Nothing yet</div>') + "</section>";
  }

  // The app's own anonymous counters (Posturaly: how long people monitor).
  var LENGTHS = [["session_lt1", "Under 1 min"], ["session_1_5", "1–5 min"], ["session_5_20", "5–20 min"],
    ["session_20_60", "20–60 min"], ["session_60p", "Over an hour"]];
  var OTHER_COUNTERS = { trial_start: "Trial starts", demo_start: "…from the homepage demo", account_start: "Account starts",
    trial_end: "Trials used up", guest_new: "New guests", signup: "Sign-ups", visitors: "Visitors (counted in the app)",
    pageviews: "Page views (counted in the app)" };
  function engagement(ia, range) {
    var wrap = document.createElement("div");
    wrap.appendChild(h("<h2>Engagement <small>from the app's own counters · days in UTC</small></h2>"));
    if (ia.error) { wrap.appendChild(h('<p class="note">Could not read the app\'s counters: ' + esc(ia.error) + "</p>")); return wrap; }
    var t = ia.totals, n = t.session_end || 0, secs = t.monitor_seconds || 0;
    var tiles = h('<div class="tiles"></div>');
    tiles.innerHTML =
      tile("Sessions timed", compact(n), "from Start to Stop") +
      tile("Time monitored", secs >= 3600 ? (secs / 3600).toFixed(1) + "<small>hours</small>" : Math.round(secs / 60) + "<small>min</small>", "all sessions together") +
      tile("Average session", !n ? "–" : secs / n < 60 ? Math.round(secs / n) + "<small>sec</small>" : dur(secs / n), n ? "per timed session" : "no sessions yet") +
      tile("Returning", compact(t.returning_start || 0), "starts by people first seen on an earlier day");
    wrap.appendChild(tiles);
    var row = h('<div class="lists" style="margin-top:10px"></div>');
    row.innerHTML = topList("Session length", LENGTHS.map(function (l) { return { k: l[1], n: t[l[0]] || 0 }; })) +
      topList("Other app counters", Object.keys(OTHER_COUNTERS).filter(function (k) { return t[k] != null; }).map(function (k) { return { k: OTHER_COUNTERS[k], n: t[k] }; }));
    wrap.appendChild(row);
    if (range !== "24h" && ia.days.length > 1) {
      var xs = ia.days.map(function (x) { return x.day; });
      var c = h('<div class="charts" style="margin-top:10px"></div>');
      c.appendChild(chartPanel("Minutes monitored per day", "", [{ name: "Minutes", color: "var(--s1)", values: ia.days.map(function (x) { return Math.round((x.counts.monitor_seconds || 0) / 60); }) }], { x: xs, kind: "bar", unit: "day", span: 30 * 86400 }));
      c.appendChild(chartPanel("Monitoring sessions per day", "", [{ name: "Sessions", color: "var(--s1)", values: ia.days.map(function (x) { return x.counts.session_end || 0; }) }], { x: xs, kind: "bar", unit: "day", span: 30 * 86400 }));
      wrap.appendChild(c);
    }
    wrap.appendChild(h('<p class="note">Sessions are timed by the app\'s server from Start to Stop (or closing the tab); only daily totals are stored, nothing per person. Counting started on the day this was deployed, so earlier days show no sessions.</p>'));
    return wrap;
  }

  // What people did in the app (apps.json "actions"), and where they came from.
  function usage(d) {
    var u = d.usage, t = d.totals, tp = d.tops;
    var wrap = document.createElement("div");
    wrap.appendChild(h("<h2>Usage <small>what people did, from the server's log</small></h2>"));
    var tiles = h('<div class="tiles"></div>');
    tiles.innerHTML =
      tile("Used the app", u.configured ? compact(u.used) : "–", u.configured ? (t.visitors ? pct(100 * u.used / t.visitors) + " of visitors · " : "") + "people per day, summed" : "no actions set up") +
      tile("Via links", compact(u.referred), "page views from another site or a tagged link");
    wrap.appendChild(tiles);
    var row = h('<div class="lists" style="margin-top:10px"></div>');
    var table = '<section class="panel list"><h3>What people did</h3>' + (u.actions.length ?
      '<table class="acts"><thead><tr><th>Action</th><th class="n">People</th><th class="n">Times</th></tr></thead><tbody>' +
      u.actions.map(function (x) {
        return '<tr' + (x.note ? ' title="' + esc(x.note) + '"' : "") + "><td>" + esc(x.label) + (x.key ? ' <span class="key" title="Counts as using the app">use</span>' : "") +
          '</td><td class="n">' + compact(x.people) + '</td><td class="n">' + compact(x.times) + "</td></tr>";
      }).join("") + "</tbody></table>" :
      '<div class="none">No actions set up for this app: add an <code>actions</code> list to its entry in <code>config/apps.json</code>.</div>') + "</section>";
    row.innerHTML = table + topList("Where people came from", tp.ref);
    wrap.appendChild(row);
    if (u.configured) {
      var xs = d.buckets.map(function (r) { return r.t; });
      var c = h('<div class="charts" style="margin-top:10px"></div>');
      c.appendChild(chartPanel(d.unit === "hour" ? "People using the app per hour" : "People using the app per day", "",
        [{ name: "People", color: slot(d.app.slot), values: d.buckets.map(function (r) { return r.used; }) }],
        { x: xs, kind: "bar", unit: d.unit, span: d.unit === "hour" ? 86400 : 30 * 86400 }));
      wrap.appendChild(c);
    }
    if (d.feedback) wrap.appendChild(feedback(d.feedback));
    wrap.appendChild(h('<p class="note">An action is a request to the app that only happens when someone uses it (creating a design, starting the camera), matched on method and path; the ones marked <span class="key">use</span> count as using the app. People are counted per day with the same salted hash as visitors, and crawlers and suspicious traffic are left out. Your own use counts too. "Via links" counts page views whose referring page is another site, or whose URL carries <code>?utm_source=</code>, <code>?ref=</code> or <code>?source=</code>: tag links you share (<code>?ref=reddit</code>) to see them here, since many apps and sites send no referrer.</p>'));
    return wrap;
  }

  // Answers from the app's feedback button.
  function feedback(fb) {
    var wrap = document.createElement("div");
    wrap.appendChild(h('<h3 class="sub">' + esc(fb.question) + " <small>" + compact(fb.people) + (fb.people === 1 ? " answer" : " answers") + "</small></h3>"));
    var row = h('<div class="lists"></div>');
    var total = fb.answers.reduce(function (s, x) { return s + x.n; }, 0);
    row.innerHTML = topList("Answers", fb.answers.map(function (x) { return { k: x.label + (total ? " · " + pct(100 * x.n / total) : ""), n: x.n }; })) +
      (fb.extra_label ? topList(fb.extra_label, fb.extra) : "");
    var cm = '<section class="panel list comments"><h3>Comments</h3>' + (fb.comments.length ? "<ul>" + fb.comments.map(function (c) {
      return '<li><div class="meta"><span class="key">' + esc(c.answer) + "</span>" + (c.extra ? " " + esc(c.extra) + (fb.extra_label ? " " + esc(fb.extra_label.toLowerCase()) : "") : "") +
        " · " + esc(new Date(c.ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })) + "</div><p>" + esc(c.comment) + "</p></li>";
    }).join("") + "</ul>" : '<div class="none">No comments yet</div>') + "</section>";
    row.appendChild(h(cm));
    wrap.appendChild(row);
    return wrap;
  }

  function renderApp(d) {
    var a = d.app, t = d.totals, b = d.buckets;
    var frag = document.createDocumentFragment();
    var hs = d.health.summary || {}, last = hs.last;
    var st = a.health ? (last ? (last.ok ? ["ok", "Up · " + ms(last.ms)] : ["bad", "Down" + (last.code ? " · HTTP " + last.code : "")]) : ["none", "Waiting for first check"]) : ["none", "No health check"];
    frag.appendChild(h('<a class="back" href="#/">← All apps</a>'));
    frag.appendChild(h('<div class="dhead"><span class="dot" style="width:14px;height:14px;border-radius:4px;background:' + slot(a.slot) + '"></span><h1>' + esc(a.name) + "</h1>" + status(st[0], st[1]) +
      (a.url ? '<a class="ext" href="' + esc(a.url) + '" target="_blank" rel="noopener">' + esc(a.url.replace(/^https?:\/\//, "")) + " ↗</a>" : "") + "</div>"));

    var errRate = t.requests ? 100 * (t.s5 || 0) / t.requests : null;
    var tiles = h('<div class="tiles"></div>');
    tiles.innerHTML =
      tile("Visitors", compact(t.visitors), "unique per day, summed") +
      tile("Page views", compact(t.pageviews), t.visitors ? (t.pageviews / t.visitors).toFixed(1) + " per visitor" : "") +
      tile("Requests", compact(t.requests), (t.requests ? pct(100 * (t.requests - t.bots - t.susp) / t.requests) + " from people · " : "") + bytes(t.bytes) + " sent") +
      tile("Crawlers", compact(t.bots), compact(t.pv_bot) + " page views · bots that say so") +
      tile("Suspicious", compact(t.susp), compact(t.pv_susp) + " page views · scanners, fake browsers") +
      tile("Server errors", errRate == null ? "–" : pct(errRate, 2), compact(t.s5) + " × 5xx · " + compact(t.s4) + " × 4xx") +
      tile("Response time", t.p95 != null ? "≤ " + ms(t.p95) : "–", t.rt_avg != null ? "p95 · average " + ms(t.rt_avg) : "p95 (not in this app's log)") +
      tile("Uptime", hs.uptime != null ? pct(100 * hs.uptime, hs.uptime < 1 ? 2 : 0) : "–", hs.checks ? compact(hs.checks) + " checks · avg " + ms(hs.avg_ms) : "no checks yet");
    frag.appendChild(tiles);

    var xs = b.map(function (r) { return r.t; });
    var span = d.unit === "hour" ? 86400 : 30 * 86400;
    var col = function (k) { return b.map(function (r) { return r[k]; }); };
    var charts = h('<div class="charts" style="margin-top:10px"></div>');
    charts.appendChild(chartPanel(d.unit === "hour" ? "Page views per hour, by source" : "Page views per day, by source", "",
      [{ name: "People", color: "var(--s1)", values: col("pageviews") }, { name: "Suspicious", color: "var(--s2)", values: col("pv_susp") }, { name: "Crawlers", color: "var(--s3)", values: col("pv_bot") }],
      { x: xs, kind: "stack", unit: d.unit, span: span }, true));
    charts.appendChild(chartPanel(d.unit === "hour" ? "New visitors per hour" : "Visitors per day", "",
      [{ name: "Visitors", color: slot(a.slot), values: col("visitors") }], { x: xs, kind: "bar", unit: d.unit, span: span }));
    var people = b.map(function (r) { return Math.max(0, r.requests - r.bots - r.susp); });
    charts.appendChild(chartPanel("Requests by source", "",
      [{ name: "People", color: "var(--s1)", values: people }, { name: "Suspicious", color: "var(--s2)", values: col("susp") }, { name: "Crawlers", color: "var(--s3)", values: col("bots") }],
      { x: xs, kind: "stack", unit: d.unit, span: span }, true));
    var ok = b.map(function (r) { return Math.max(0, r.requests - r.s4 - r.s5); });
    charts.appendChild(chartPanel("Requests by result", "",
      [{ name: "OK (2xx/3xx)", color: "var(--s1)", values: ok }, { name: "Client error (4xx)", color: "var(--s4)", values: col("s4") }, { name: "Server error (5xx)", color: "var(--s8)", values: col("s5") }],
      { x: xs, kind: "stack", unit: d.unit, span: span }, true));
    frag.appendChild(charts);
    var p95panel = chartPanel("Response time (p95)", "upper bound of the slowest 5%",
      [{ name: "p95", color: "var(--s1)", values: col("p95") }], { x: xs, kind: "line", fmt: ms, unit: d.unit, span: span });

    // health + containers
    var hx = d.health.series.map(function (r) { return r.t; });
    var cs = {};
    d.container_series.forEach(function (r) { (cs[r.name] = cs[r.name] || []).push(r); });
    var names = Object.keys(cs);
    var cx = Array.from(new Set(d.container_series.map(function (r) { return r.t; }))).sort(function (p, q) { return p - q; });
    function cser(key) {
      return names.map(function (nm, i) {
        var by = {}; cs[nm].forEach(function (r) { by[r.t] = r[key]; });
        return { name: nm, color: slot(i), values: cx.map(function (tt) { return by[tt] == null ? null : by[tt]; }) };
      });
    }
    var sspan = { "24h": 86400, "7d": 604800, "30d": 2592000 }[d.range];
    frag.appendChild(usage(d));
    if (d.inapp) frag.appendChild(engagement(d.inapp, d.range));
    frag.appendChild(h("<h2>Health &amp; resources</h2>"));
    var c2 = h('<div class="charts"></div>');
    c2.appendChild(p95panel);
    c2.appendChild(chartPanel("Health check latency", a.health ? a.health.replace(/^https?:\/\//, "") : "not configured",
      [{ name: "Latency", color: "var(--s1)", values: d.health.series.map(function (r) { return r.ms; }) }], { x: hx, kind: "line", fmt: ms, span: sspan }));
    c2.appendChild(chartPanel("Container CPU", "", cser("cpu"), { x: cx, kind: "line", fmt: function (v) { return v.toFixed(v < 10 ? 1 : 0) + "%"; }, span: sspan }));
    c2.appendChild(chartPanel("Container memory", "", cser("mem"), { x: cx, kind: "line", fmt: function (v) { return bytes(v); }, span: sspan }));
    frag.appendChild(c2);
    if (d.health.incidents.length) {
      frag.appendChild(h('<div class="panel tablewrap" style="margin-top:10px"><table><thead><tr><th>Failed check</th><th>Result</th><th class="n">Time</th></tr></thead><tbody>' +
        d.health.incidents.map(function (r) {
          return "<tr><td>" + esc(new Date(r.ts * 1000).toLocaleString()) + "</td><td>" + status("bad", r.code ? "HTTP " + r.code : (r.err || "No response")) + '</td><td class="n">' + ms(r.ms) + "</td></tr>";
        }).join("") + "</tbody></table></div>"));
    }

    // tops
    frag.appendChild(h("<h2>Audience</h2>"));
    var tp = d.tops;
    var lists = h('<div class="lists"></div>');
    lists.innerHTML = topList("Top pages", tp.path) +
      topList("Countries", tp.country, function (k) { return country(k) + " (" + k + ")"; }) +
      topList("Browsers", tp.browser) + topList("Operating systems", tp.os) + topList("Devices", tp.device) +
      topList("Not found (404)", tp.notfound);
    frag.appendChild(lists);

    frag.appendChild(h("<h2>Bots <small>left out of visitors and page views</small></h2>"));
    var bl = h('<div class="lists"></div>');
    bl.innerHTML = topList("Crawlers and tools", tp.bot) + topList("Suspicious, and why", tp.suspect);
    frag.appendChild(bl);
    frag.appendChild(h('<p class="note">Crawlers name themselves in their user agent (search engines, link previews, curl). Suspicious requests claim to be a browser but give themselves away: probing for config files, a browser version years out of date, or missing headers that every real browser sends (<code>Accept-Language</code>, <code>Sec-Fetch-Mode</code>; recorded for apps on the shared log, not for apps with their own log file), or loading more than 8 pages in a minute (the whole day then counts as suspicious). Requests from this server itself (tests, tools) are listed as crawlers. Pages fetched in the background, by a service worker caching the app or a script, are not counted as page views at all.</p>'));

    frag.appendChild(h("<h2>Clicks &amp; events</h2>"));
    var ev = h('<div class="lists"></div>');
    ev.innerHTML = topList("Events", tp.event) + topList("Clicks", tp.click);
    frag.appendChild(ev);
    var snip = h('<div class="panel snippet" style="margin-top:10px"><code></code><button class="ghost" type="button">Copy</button></div>');
    snip.querySelector("code").textContent = d.snippet;
    snip.querySelector("button").addEventListener("click", function (e) {
      navigator.clipboard.writeText(d.snippet).then(function () { e.target.textContent = "Copied"; setTimeout(function () { e.target.textContent = "Copy"; }, 1500); });
    });
    frag.appendChild(snip);
    frag.appendChild(h('<p class="note">Clicks need the tracking script above in the app\'s pages (and <code>https://dash.rndrs.com</code> allowed in its CSP for <code>script-src</code> and <code>connect-src</code>). It sets no cookies and records outbound links, clicks on elements with a <code>data-track="name"</code> attribute, and calls to <code>appdash("event-name")</code>. Page views and visitors above come from the nginx logs and need nothing in the app.</p>'));

    view.replaceChildren(frag);
  }

  // ── router ────────────────────────────────────────────────────────────────
  function route() {
    clearTimeout(S.timer);
    var m = location.hash.match(/^#\/app\/(.+)$/);
    var url = m ? "/api/app/" + m[1] + "?range=" + S.range : "/api/overview?range=" + S.range;
    var scroll = window.scrollY;
    get(url).then(function (d) {
      setLive(true);
      if (m) { renderApp(d); document.title = d.app.name + " · AppDash"; }
      else { renderOverview(d); document.title = "AppDash"; }
      if (S.keepScroll) window.scrollTo(0, scroll);
      S.keepScroll = false;
    }).catch(function (e) {
      setLive(false);
      if (!view.children.length) view.innerHTML = '<p class="note">Could not load: ' + esc(e.message) + "</p>";
    }).finally(function () {
      S.timer = setTimeout(function () { S.keepScroll = true; route(); }, 30000);
    });
  }

  document.getElementById("range").addEventListener("click", function (e) {
    var r = e.target.dataset && e.target.dataset.r;
    if (!r) return;
    S.range = r;
    localStorage.setItem("appdash-range", r);
    syncRange();
    S.keepScroll = true;
    route();
  });
  function syncRange() {
    document.querySelectorAll("#range button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.r === S.range)); });
  }
  var theme = localStorage.getItem("appdash-theme");
  if (theme) root.dataset.theme = theme;
  document.getElementById("theme").addEventListener("click", function () {
    var dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    localStorage.setItem("appdash-theme", root.dataset.theme);
  });
  window.addEventListener("hashchange", function () { window.scrollTo(0, 0); route(); });
  setInterval(function () { setLive(false); }, 15000);
  syncRange();
  route();
})();
