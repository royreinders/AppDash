"""HTTP server (stdlib only). Listens on loopback; the host's nginx terminates TLS in front of it."""
import json
import os
import sys
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import api, auth, collector, config, db, weblogs

STATIC = os.path.join(os.path.dirname(__file__), "static")
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon"}
PUBLIC_STATIC = {"app.css", "login.js", "favicon.svg"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
_static_cache = {}


def _static(name):
    if name not in _static_cache or os.environ.get("APPDASH_DEV"):
        with open(os.path.join(STATIC, name), "rb") as f:
            _static_cache[name] = f.read()
    return _static_cache[name]


class Handler(BaseHTTPRequestHandler):
    server_version = "AppDash"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # nginx already logs every request
        pass

    # ── helpers ──
    @property
    def ip(self):
        return self.headers.get("X-Real-IP") or self.client_address[0]

    def user(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        m = c.get(auth.COOKIE)
        return auth.check_session(m.value) if m else None

    def send(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=None, cache="no-store"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, separators=(",", ":"), default=str), "application/json")

    def redirect(self, to, headers=None):
        h = {"Location": to}
        h.update(headers or {})
        self.send(303, b"", headers=h)

    def body(self, limit=4096):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            return None
        return self.rfile.read(n) if n else b""

    def same_origin(self):
        o = self.headers.get("Origin")
        return o is None or o == config.PUBLIC_URL or o.startswith(("http://127.0.0.1", "http://localhost"))

    # ── routes ──
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlsplit(self.path)
        p, qs = u.path, parse_qs(u.query)
        rng = (qs.get("range") or ["24h"])[0]
        if p == "/healthz":
            return self.send(200, "ok")
        if p == "/t.js":
            return self.send(200, _static("t.js"), TYPES[".js"], cache="public, max-age=3600",
                             headers={"Access-Control-Allow-Origin": "*"})
        if p == "/login":
            if self.user():
                return self.redirect("/")
            return self.send(200, _static("login.html"), TYPES[".html"])
        if p.startswith("/static/"):
            name = p[len("/static/"):]
            if "/" in name or name.startswith(".") or not os.path.isfile(os.path.join(STATIC, name)):
                return self.send(404, "not found")
            if name not in PUBLIC_STATIC and not self.user():
                return self.send(401, "login required")
            return self.send(200, _static(name), TYPES.get(os.path.splitext(name)[1], "application/octet-stream"),
                             cache="no-cache")
        if p == "/favicon.ico":
            return self.send(200, _static("favicon.svg"), TYPES[".svg"], cache="public, max-age=86400")

        user = self.user()
        if p.startswith("/api/"):
            if not user:
                return self.json({"error": "login required"}, 401)
            try:
                if p == "/api/overview":
                    return self.json(api.overview(rng))
                if p.startswith("/api/app/"):
                    d = api.app_detail(p[len("/api/app/"):], rng)
                    return self.json(d) if d else self.json({"error": "unknown app"}, 404)
                if p == "/api/me":
                    return self.json({"user": user})
            except Exception as e:
                import traceback
                traceback.print_exc()
                return self.json({"error": str(e)}, 500)
            return self.json({"error": "not found"}, 404)
        if p == "/" or p == "/index.html":
            if not user:
                return self.redirect("/login")
            return self.send(200, _static("index.html"), TYPES[".html"])
        return self.send(404, "not found")

    def do_OPTIONS(self):
        if self.path.split("?")[0] == "/t":
            return self.send(204, b"", headers=self._cors() or {})
        return self.send(405, "")

    def _cors(self):
        o = self.headers.get("Origin") or ""
        host = urlsplit(o).hostname or ""
        if any(host in a["hosts"] for a in config.apps()):
            return {"Access-Control-Allow-Origin": o, "Access-Control-Allow-Methods": "POST",
                    "Access-Control-Allow-Headers": "Content-Type", "Vary": "Origin"}
        return None

    def do_POST(self):
        p = urlsplit(self.path).path
        if p == "/t":
            return self._track()
        if not self.same_origin():
            return self.send(403, "bad origin")
        if p == "/login":
            raw = self.body(2048)
            if raw is None:
                return self.send(413, "too large")
            form = parse_qs(raw.decode("utf-8", "replace"))
            if auth.throttled(self.ip):
                return self.redirect("/login?e=throttled")
            user = (form.get("user") or [""])[0]
            pw = (form.get("password") or [""])[0]
            if auth.login(user, pw):
                auth.clear_failures(self.ip)
                tok = auth.make_session(user)
                ck = "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict" % (
                    auth.COOKIE, tok, config.SESSION_HOURS * 3600)
                return self.redirect("/", {"Set-Cookie": ck})
            auth.note_failure(self.ip)
            time.sleep(0.5)
            return self.redirect("/login?e=1")
        if p == "/logout":
            ck = "%s=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" % auth.COOKIE
            return self.redirect("/login", {"Set-Cookie": ck})
        return self.send(404, "not found")

    def _track(self):
        cors = self._cors()
        if not cors:
            return self.send(403, "origin not allowed")
        raw = self.body(2048)
        try:
            d = json.loads(raw or b"{}")
            app = str(d.get("a", ""))
            name = str(d.get("n", ""))[:80].strip()
            path = str(d.get("p", ""))[:200]
        except Exception:
            return self.send(400, "bad request", headers=cors)
        o_host = urlsplit(self.headers.get("Origin")).hostname
        a = next((x for x in config.apps() if x["id"] == app), None)
        if not a or o_host not in a["hosts"] or not name:
            return self.send(400, "bad request", headers=cors)
        try:
            weblogs.record_event(app, name, path)
        except Exception:
            return self.send(500, "", headers=cors)
        return self.send(204, b"", headers=cors)


def main():
    if not config.SECRET or len(config.SECRET) < 32:
        sys.exit("APPDASH_SECRET must be set (32+ chars). See README.")
    if not config.ADMIN_HASH:
        print("warning: APPDASH_ADMIN_PASSWORD_HASH is empty, nobody can log in", file=sys.stderr)
    db.init()
    collector.start()
    srv = ThreadingHTTPServer((config.LISTEN, config.PORT), Handler)
    srv.daemon_threads = True
    print("AppDash listening on %s:%d" % (config.LISTEN, config.PORT), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
