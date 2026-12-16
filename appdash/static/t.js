/* AppDash click tracker. No cookies, no storage, no identifiers.
   <script defer src="https://dash.rndrs.com/t.js" data-app="your-app-id"></script>
   Records: outbound link clicks, clicks on [data-track="name"], and appdash("event-name"). */
(function () {
  var s = document.currentScript;
  if (!s) return;
  var app = s.getAttribute("data-app");
  var endpoint = new URL("/t", s.src).href;
  function send(name, path) {
    var body = JSON.stringify({ a: app, n: String(name).slice(0, 80), p: String(path || location.pathname).slice(0, 200) });
    try {
      if (navigator.sendBeacon && navigator.sendBeacon(endpoint, new Blob([body], { type: "text/plain" }))) return;
    } catch (e) {}
    try { fetch(endpoint, { method: "POST", body: body, keepalive: true, mode: "cors", credentials: "omit", headers: { "Content-Type": "text/plain" } }); } catch (e) {}
  }
  window.appdash = function (name) { if (name) send(name); };
  document.addEventListener("click", function (e) {
    var el = e.target && e.target.closest ? e.target.closest("[data-track], a[href]") : null;
    if (!el) return;
    var named = el.getAttribute("data-track");
    if (named) return send(named);
    try {
      var u = new URL(el.href, location.href);
      if (u.host !== location.host && /^https?:$/.test(u.protocol)) send("Outbound link", u.host);
    } catch (err) {}
  }, true);
})();
