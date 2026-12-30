"""Tails nginx access logs and turns them into traffic statistics.

Two formats are understood:
  * "json"     - AppDash's own http-level log (deploy/nginx/http.conf); every server block that
                 has no access_log of its own writes here, with host, timing and country.
  * "combined" - nginx's default format, for apps that keep their own log file (an app entry in
                 apps.json can name one under "log"). It has no host, so the app is fixed.
No IP address or user agent is stored; visitors are counted with a hash salted per day.
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from . import config, db

BOT_RE = re.compile(
    r"bot|crawl|spider|slurp|curl|wget|python|go-http|java/|okhttp|libwww|httpclient|headless|"
    r"monitor|uptime|preview|scan|zgrab|masscan|nmap|nikto|facebookexternalhit|lighthouse|"
    r"axios|node-fetch|undici|ahrefs|semrush|mj12|dataforseo|bytespider|gptbot|claudebot|"
    r"expanse|censys|palo alto|l9scan|leakix|httpx|aiohttp",
    re.I,
)
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<m>[A-Z]+) (?P<u>\S+)[^"]*" (?P<s>\d{3}) (?P<b>\d+|-) '
    r'"(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)
STATIC_RE = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|map|json|txt|xml|wasm|webmanifest|tflite|task|mp4|webm)$", re.I)
# Vulnerability probes; SPAs often answer them with 200 + index.html, so they would look like page views.
PROBE_RE = re.compile(
    r"/\.|\.(php\d?|env|ya?ml|ini|bak|sql|asp|aspx|jsp|cgi|conf|config|log|old|orig|swp|zip|tar|gz|rar|7z|pem|key)$|"
    r"wp-|wordpress|phpmyadmin|/cgi-bin|/vendor/|/actuator|/telescope|/debug|/console|/admin/config|/server-status",
    re.I,
)
# Crawlers and tools that say what they are, by name (for the "Crawlers" list).
BOT_NAME_RE = re.compile(r"(\w[\w.-]*?(?:bot|spider|crawler|scanner|Scan))\b|"
                         r"(curl|wget|python-requests|python-urllib|aiohttp|httpx|Go-http-client|okhttp|Java|libwww-perl|"
                         r"node-fetch|axios|undici|HeadlessChrome|facebookexternalhit|zgrab|masscan|Nmap|Nikto|"
                         r"Lighthouse|Expanse|CensysInspect|Palo Alto|Uptime[\w-]*|Monitor[\w-]*)", re.I)
# "Mozilla/5.0 (compatible; Name/1.0; +url)": only crawlers (and Internet Explorer) use this form.
COMPAT_RE = re.compile(r"\(compatible; ([^;/)]+)")
VER_RE = re.compile(r"(Chrome|CriOS|Firefox|FxiOS)/(\d+)|Version/(\d+)[.\d]* (?:Mobile/\S+ )?Safari/")


def _current_chrome():
    """Chrome and Firefox ship a major version every four weeks; Chrome 120 came out on 2023-12-05."""
    return 120 + int((time.time() - 1701734400) // (28 * 86400))


def outdated(ua):
    """True for browser versions so old that real people almost never still run them: Chrome and
    Firefox update themselves, so a version more than a year (Chrome) or two years (Firefox, with
    its long-term releases) behind is nearly always a script with a copied user agent."""
    m = VER_RE.search(ua)
    if not m:
        return False
    cur = _current_chrome()
    if m.group(1):
        v = int(m.group(2))
        if m.group(1) in ("Chrome", "CriOS"):
            return v < cur - 13
        return v < cur - 26
    return int(m.group(3)) < 15  # Safari before 15 (2021)


_self_ips = {"cache": None, "at": 0}


def self_ips():
    """This server's own addresses (host network: /proc/net is the host's), re-read every 10 minutes.
    Requests from them are tests and tools run here, not visitors."""
    now = time.time()
    if _self_ips["cache"] is not None and now - _self_ips["at"] < 600:
        return _self_ips["cache"]
    ips = {"127.0.0.1", "::1"} | {x.strip() for x in os.environ.get("APPDASH_SELF_IPS", "").split(",") if x.strip()}
    try:
        prev = None
        with open(os.path.join(config.PROC, "net/fib_trie")) as f:
            for line in f:
                t = line.strip()
                if t.startswith("|--"):
                    prev = t[3:].strip()
                elif t == "/32 host LOCAL" and prev:
                    ips.add(prev)
    except OSError:
        pass
    try:
        with open(os.path.join(config.PROC, "net/if_inet6")) as f:
            for line in f:
                h = line.split()[0]
                ips.add(str(ipaddress.IPv6Address(int(h, 16))))
    except (OSError, ValueError, IndexError):
        pass
    _self_ips.update(cache=ips, at=now)
    return ips


def classify(ua, path, al, sfm, ip=None):
    """('human'|'bot'|'suspect', label). al / sfm are the Accept-Language and Sec-Fetch-Mode headers,
    None when the log format does not record them."""
    if ip and ip in self_ips():
        return "bot", "This server (own tests)"
    if not ua or ua == "-":
        return "suspect", "No user agent"
    compat = COMPAT_RE.search(ua)
    if BOT_RE.search(ua) or (compat and "MSIE" not in ua and "Trident" not in ua):
        m = BOT_NAME_RE.search(ua)
        if m:
            name = m.group(1) or m.group(2)
        elif compat:
            name = compat.group(1).strip()
        else:
            name = ua.split("/")[0].split(" ")[0]
        return "bot", name[:40]
    if PROBE_RE.search(path):
        return "suspect", "Vulnerability probe"
    if not ua.startswith("Mozilla/5.0"):
        return "suspect", "Not a browser"
    if outdated(ua):
        return "suspect", "Outdated browser version"
    if al is not None and not al:
        return "suspect", "No Accept-Language header"
    if sfm is not None and not sfm and _sends_sec_fetch(ua):
        return "suspect", "No Sec-Fetch headers"
    return "human", None


def _sends_sec_fetch(ua):
    """Chrome 76+, Firefox 90+ and Safari 16.4+ send Sec-Fetch-* on every request."""
    m = VER_RE.search(ua)
    if not m:
        return False
    if m.group(1):
        return int(m.group(2)) >= (76 if m.group(1) in ("Chrome", "CriOS") else 90)
    return int(m.group(3)) >= 17


RT_EDGES = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5)
MAX_READ = 32 * 1024 * 1024
OTHER = "_other"  # traffic for hostnames that belong to no registered app (scanners, IP hits)


def ua_parts(ua):
    u = ua.lower()
    if "edg/" in u:
        b = "Edge"
    elif "opr/" in u or "opera" in u:
        b = "Opera"
    elif "samsungbrowser" in u:
        b = "Samsung"
    elif "firefox/" in u or "fxios" in u:
        b = "Firefox"
    elif "chrome/" in u or "crios" in u:
        b = "Chrome"
    elif "safari/" in u:
        b = "Safari"
    else:
        b = "Other"
    if "iphone" in u or "ipad" in u or "ios" in u:
        o = "iOS"
    elif "android" in u:
        o = "Android"
    elif "windows" in u:
        o = "Windows"
    elif "mac os" in u or "macintosh" in u:
        o = "macOS"
    elif "cros" in u:
        o = "ChromeOS"
    elif "linux" in u:
        o = "Linux"
    else:
        o = "Other"
    if "ipad" in u or "tablet" in u:
        d = "Tablet"
    elif "mobi" in u or "iphone" in u or "android" in u:
        d = "Mobile"
    else:
        d = "Desktop"
    return b, o, d


FAST = "Too fast for a person"
PACE_PAGES, PACE_WINDOW = 8, 60   # more page views than this within the window: a script, not a person
_since = {"t": None}             # during a rebuild: ignore log lines before this time
_pace = {}                        # (app, day, who) -> {"ts": [page view times], "flagged": bool, "mine": [...]}


def _pace_flagged(app, day, who, page_ts, agg):
    """True once this person-day is known to be too fast; a page view that crosses the limit flags it
    and takes back everything already counted for it that day."""
    st = _pace.setdefault((app, day, who), {"ts": [], "flagged": False, "mine": []})
    if st["flagged"]:
        return True
    if page_ts is None:
        return False
    st["ts"] = [t for t in st["ts"] if page_ts - t <= PACE_WINDOW] + [page_ts]
    if len(st["ts"]) > PACE_PAGES:
        st["flagged"] = True
        agg.take_back(app, day, who, st["mine"])
        st["mine"] = []
        return True
    return False


def _pace_remember(app, day, who, contrib):
    _pace[(app, day, who)]["mine"].append(contrib)
    if len(_pace) > 5000:
        _pace_prune()


def _pace_prune():
    """Keep each app's newest two days (logs are read oldest first, also during a rebuild)."""
    newest = {}
    for app, day, _ in _pace:
        newest[app] = max(newest.get(app, day), day)
    for k in list(_pace):
        if k[1] < (datetime.strptime(newest[k[0]], "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d"):
            del _pace[k]


class Agg:
    """Collects one batch of counters, then writes them in a single transaction."""

    def __init__(self):
        self.hourly = defaultdict(lambda: defaultdict(float))
        self.minute = defaultdict(lambda: [0, 0])
        self.top = defaultdict(int)
        self.visitors = set()
        self.actions = set()
        self.forget = set()
        self.salts = {}

    def salt(self, day):
        s = self.salts.get(day)
        if s is None:
            r = db.one("SELECT salt FROM salts WHERE day=?", (day,))
            if r:
                s = r["salt"]
            else:
                s = secrets.token_hex(16)
                db.conn().execute("INSERT OR IGNORE INTO salts(day,salt) VALUES(?,?)", (day, s))
                s = db.one("SELECT salt FROM salts WHERE day=?", (day,))["salt"]
            self.salts[day] = s
        return s

    def add(self, app, r, own_hosts):
        ts, status, ua = r["ts"], r["status"], r["ua"] or ""
        hour = int(ts) // 3600 * 3600
        h = self.hourly[(app, hour)]
        h["requests"] += 1
        h["bytes"] += r["nbytes"]
        h["s%d" % min(max(status // 100, 2), 5)] += 1
        rt = r["rt"]
        if rt is not None:
            h["rt_sum"] += rt
            h["rt_n"] += 1
            b = 6
            for i, edge in enumerate(RT_EDGES):
                if rt < edge:
                    b = i
                    break
            h["rt_b%d" % b] += 1
        mn = self.minute[(app, int(ts) // 60 * 60)]
        mn[0] += 1
        if app == OTHER:
            return
        path = r["uri"].split("?", 1)[0][:200] or "/"
        day = config.local_day(ts)
        if r["ctype"] is not None:
            is_page = r["ctype"].startswith("text/html")
        else:
            is_page = not STATIC_RE.search(path) and not path.startswith(("/api/", "/_next/", "/assets/"))
        is_page = is_page and r["method"] == "GET" and status == 200
        # A page fetched in the background (a service worker caching the app, a script) is no visit:
        # browsers send Sec-Fetch-Mode "navigate" only for real navigations, and a worker's fetches
        # carry the worker's script as referrer.
        sfm = r.get("sfm")
        background = r["method"] == "GET" and (
            (r["ctype"] or "").startswith("text/html") and sfm not in (None, "", "navigate")
            or (r["ref"] or "").split("?", 1)[0].endswith(".js"))
        if background:
            is_page = False

        kind, label = classify(ua, path, r.get("al"), sfm, r["ip"])
        who = None
        if kind == "human":
            who = self.person(app, day, r)
            if _pace_flagged(app, day, who, ts if is_page else None, self):
                kind, label = "suspect", FAST
        if kind != "human":
            h["bots" if kind == "bot" else "susp"] += 1
            if is_page:
                h["pv_bot" if kind == "bot" else "pv_susp"] += 1
            self.top[(app, day, "bot" if kind == "bot" else "suspect", label)] += 1
            return
        mine = []  # what this request added, so it can be taken back if the "person" turns out to be a bot
        if status == 404:
            mine.append((app, day, "notfound", path))
        if not background:
            mine += self.add_actions(app, r, day, hour, path, who)
        if is_page:
            h["pageviews"] += 1
            mn[1] += 1
            mine.append((app, day, "path", path))
            ref = r["ref"]
            rh = ""
            if ref and ref != "-":
                try:
                    rh = (urlsplit(ref).hostname or "").lower()
                except ValueError:
                    rh = ""
                if rh.startswith("www."):
                    rh = rh[4:]
            if rh and rh not in own_hosts:
                mine.append((app, day, "ref", rh))
            else:
                src = _campaign(r["uri"])
                if src:
                    mine.append((app, day, "ref", src))
            cc = r["cc"]
            if cc and len(cc) == 2 and cc not in ("XX", "T1"):
                mine.append((app, day, "country", cc.upper()))
            b, o, d = ua_parts(ua)
            mine += [(app, day, "browser", b), (app, day, "os", o), (app, day, "device", d)]
            self.visitors.add((app, day, hour, who))
        for k in mine:
            self.top[k] += 1
        _pace_remember(app, day, who, (hour, int(ts) // 60 * 60, is_page, mine))

    def take_back(self, app, day, who, contribs):
        """A "person" was too fast: move what they added from people to suspicious traffic."""
        for hour, minute, was_page, keys in contribs:
            h = self.hourly[(app, hour)]
            h["susp"] += 1
            if was_page:
                h["pageviews"] -= 1
                h["pv_susp"] += 1
                self.minute[(app, minute)][1] -= 1
            for k in keys:
                self.top[k] -= 1
            self.top[(app, day, "suspect", FAST)] += 1
        self.visitors = {x for x in self.visitors if not (x[0] == app and x[1] == day and x[3] == who)}
        self.actions = {x for x in self.actions if not (x[0] == app and x[1] == day and x[4] == who)}
        self.forget.add((app, day, who))

    def person(self, app, day, r):
        """Salted daily hash of IP address and browser: the same person on the same day, nothing more."""
        ipkey = "%s|%s|%s|%s" % (self.salt(day), app, r["ua"] or "-", r["ip"])
        return hashlib.sha256(ipkey.encode()).hexdigest()[:20]

    def add_actions(self, app, r, day, hour, path, who):
        """The app's "actions" (apps.json) that this request from a person is; returns their counter keys."""
        keys = []
        if r["status"] >= 400:
            return keys
        for label, method, rx, _key in config.actions_of(app):
            if r["method"] == method and rx.search(path):
                keys.append((app, day, "action", label))
                self.actions.add((app, day, hour, label, who))
        return keys

    def flush(self):
        if not (self.hourly or self.minute or self.top or self.visitors or self.actions or self.forget):
            return
        c = db.conn()
        c.execute("BEGIN")
        try:
            for (app, hour), vals in self.hourly.items():
                cols = list(vals.keys())
                c.execute(
                    "INSERT INTO hourly(app,hour,%s) VALUES(?,?,%s) ON CONFLICT(app,hour) DO UPDATE SET %s"
                    % (",".join(cols), ",".join("?" * len(cols)), ",".join("%s=%s+excluded.%s" % (k, k, k) for k in cols)),
                    (app, hour, *[vals[k] for k in cols]),
                )
            for (app, ts), (r, p) in self.minute.items():
                c.execute(
                    "INSERT INTO minute(app,ts,requests,pageviews) VALUES(?,?,?,?) ON CONFLICT(app,ts) DO UPDATE SET "
                    "requests=requests+excluded.requests, pageviews=pageviews+excluded.pageviews",
                    (app, ts, r, p),
                )
            for (app, day, kind, k), n in self.top.items():
                c.execute(
                    "INSERT INTO daily_top(app,day,kind,k,n) VALUES(?,?,?,?,?) ON CONFLICT(app,day,kind,k) DO UPDATE SET n=n+excluded.n",
                    (app, day, kind, k, n),
                )
            c.executemany("INSERT OR IGNORE INTO visitors(app,day,hour,v) VALUES(?,?,?,?)", list(self.visitors))
            c.executemany("INSERT OR IGNORE INTO actions(app,day,hour,label,v) VALUES(?,?,?,?,?)", list(self.actions))
            for app, day, who in self.forget:
                c.execute("DELETE FROM visitors WHERE app=? AND day=? AND v=?", (app, day, who))
                c.execute("DELETE FROM actions WHERE app=? AND day=? AND v=?", (app, day, who))
            if self.forget:
                c.execute("DELETE FROM daily_top WHERE n<=0")
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        self.__init__()


def _parse_json(line):
    try:
        r = json.loads(line)
    except ValueError:
        return None
    try:
        ts = datetime.fromisoformat(r["t"]).timestamp()
    except (KeyError, ValueError):
        return None
    ut = r.get("ut") or ""
    rt = r.get("rt")
    # Prefer the upstream time for proxied apps (what the app itself took), else nginx's total.
    try:
        rt = float(ut.split(",")[-1].strip()) if ut and ut != "-" else float(rt)
    except (TypeError, ValueError):
        rt = None
    return dict(
        host=r.get("h", ""), ip=r.get("ip", ""), ts=ts, method=r.get("m", ""), uri=r.get("u", "/"),
        status=int(r.get("s", 0)), nbytes=int(r.get("b", 0) or 0), rt=rt, ref=r.get("ref", ""),
        ua=r.get("ua", ""), cc=r.get("cc", ""), ctype=(r.get("ct") or "").lower(),
        # Older lines lack these keys: None means "not recorded", "" means "not sent".
        al=r.get("al"), sfm=r.get("sfm"),
    )


def _parse_combined(line):
    m = COMBINED_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["t"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None
    return dict(
        host=None, ip=m["ip"], ts=ts, method=m["m"], uri=m["u"], status=int(m["s"]),
        nbytes=0 if m["b"] == "-" else int(m["b"]), rt=None, ref=m["ref"], ua=m["ua"], cc="", ctype=None,
        al=None, sfm=None,
    )


def _read_from(path, pos):
    """Return (complete lines, new position) starting at byte pos."""
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read(MAX_READ)
    end = data.rfind(b"\n")
    if end < 0:
        return [], pos
    chunk = data[: end + 1]
    return chunk.decode("utf-8", "replace").splitlines(), pos + len(chunk)


def tail(path, fmt, fixed_app=None, sink=None):
    """Process whatever is new in path (following daily rotation to path.1). With sink, each parsed
    line goes to sink(r) instead of the traffic counters."""
    try:
        st = os.stat(path)
    except OSError:
        return 0
    cur = db.one("SELECT inode,pos FROM cursors WHERE path=?", (path,))
    batches = []
    if cur is None:
        # First sight: take the rotated file too, so stats start with some history.
        try:
            st1 = os.stat(path + ".1")
            batches.append((path + ".1", 0, st1.st_ino))
        except OSError:
            pass
        batches.append((path, 0, st.st_ino))
    elif cur["inode"] != st.st_ino:
        try:
            st1 = os.stat(path + ".1")
            if st1.st_ino == cur["inode"]:
                batches.append((path + ".1", cur["pos"], st1.st_ino))
        except OSError:
            pass
        batches.append((path, 0, st.st_ino))
    else:
        pos = cur["pos"] if st.st_size >= cur["pos"] else 0
        if st.st_size == pos:
            return 0
        batches.append((path, pos, st.st_ino))

    parse = _parse_json if fmt == "json" else _parse_combined
    hosts_of = {a["id"]: set(h.removeprefix("www.") for h in a["hosts"]) for a in config.apps()}
    n = 0
    agg = Agg()
    for p, pos, ino in batches:
        while True:
            try:
                lines, newpos = _read_from(p, pos)
            except OSError:
                break
            for line in lines:
                r = parse(line)
                if not r or (_since["t"] and not sink and r["ts"] < _since["t"]):
                    continue
                n += 1
                if sink:
                    sink(r, agg)
                    continue
                app = fixed_app or config.app_for_host(r["host"]) or OTHER
                agg.add(app, r, hosts_of.get(app, set()))
            agg.flush()
            if p == path:
                db.conn().execute(
                    "INSERT INTO cursors(path,inode,pos) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET inode=excluded.inode,pos=excluded.pos",
                    (path, ino, newpos),
                )
            if newpos == pos or len(lines) == 0:
                break
            pos = newpos
    return n


def _ingest_file(path, fmt, fixed_app=None):
    """Read one whole (possibly gzipped) rotated log; used by rebuild()."""
    import gzip
    parse = _parse_json if fmt == "json" else _parse_combined
    hosts_of = {a["id"]: set(h.removeprefix("www.") for h in a["hosts"]) for a in config.apps()}
    opener = gzip.open if path.endswith(".gz") else open
    agg, n = Agg(), 0
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            r = parse(line)
            if not r or (_since["t"] and r["ts"] < _since["t"]):
                continue
            app = fixed_app or config.app_for_host(r["host"]) or OTHER
            agg.add(app, r, hosts_of.get(app, set()))
            n += 1
            if n % 5000 == 0:
                agg.flush()
    agg.flush()
    return n


def _first_ts(path):
    """Time of the first line of a log file, or None."""
    import gzip
    opener = gzip.open if path.endswith(".gz") else open
    parse = _parse_json if path.split("/")[-1].startswith(os.path.basename(config.NGINX_JSON_LOG)) else _parse_combined
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f):
                r = parse(line) or _parse_combined(line)
                if r:
                    return r["ts"]
                if n > 50:
                    return None
    except OSError:
        return None
    return None


def _traffic_sources():
    sources = [(config.NGINX_JSON_LOG, "json", None)]
    for a in config.apps():
        lg = a.get("log")
        if lg and lg.get("path"):
            sources.append((lg["path"], lg.get("format", "combined"), a["id"]))
    return sources


def _rotated(path):
    """Rotated files still on disk, oldest first: .14.gz ... .2.gz (.1 and the live file come via tail)."""
    out = []
    for i in range(14, 1, -1):
        for p in (path + ".%d.gz" % i, path + ".%d" % i):
            if os.path.exists(p):
                out.append(p)
    return out


def rebuild():
    """Recount the traffic statistics (after the counting rules change) for the days the logs on disk
    still cover in full; earlier days keep the counts they have. Client-side events, clicks and
    feedback are kept: they are not in these logs."""
    sources = _traffic_sources()
    # First local day that every log holds from its start, ignoring logs that started later
    # (an app that moved to its own log: its earlier lines are in the shared log).
    main_start = None
    starts = []
    for path, _fmt, _app in sources:
        files = _rotated(path) + [p for p in (path + ".1", path) if os.path.exists(p)]
        t = _first_ts(files[0]) if files else None
        if t is not None:
            starts.append(t)
            if path == config.NGINX_JSON_LOG:
                main_start = t
    if main_start is None:
        return 0
    first = max(t for t in starts if t <= main_start + 86400)
    d0 = datetime.fromtimestamp(first, config.TZ).date() + timedelta(days=1)
    day0 = d0.strftime("%Y-%m-%d")
    t0 = int(datetime(d0.year, d0.month, d0.day, tzinfo=config.TZ).timestamp())
    c = db.conn()
    c.execute("BEGIN")
    c.execute("DELETE FROM hourly WHERE hour>=?", (t0,))
    c.execute("DELETE FROM minute WHERE ts>=?", (t0,))
    for t in ("visitors", "actions"):
        c.execute("DELETE FROM %s WHERE day>=?" % t, (day0,))
    c.execute("DELETE FROM daily_top WHERE day>=? AND kind NOT IN ('event','click')", (day0,))
    for path, _fmt, _app in sources:
        c.execute("DELETE FROM cursors WHERE path=?", (path,))
    c.execute("COMMIT")
    _pace.clear()
    _since["t"] = t0
    n = 0
    try:
        for path, fmt, app in sources:
            for p in _rotated(path):
                n += _ingest_file(p, fmt, app)
            n += tail(path, fmt, app)
    finally:
        _since["t"] = None
    print("traffic recounted from %s on (earlier days kept)" % day0, flush=True)
    return n


def recount_actions():
    """An app's actions changed: recount (actions depend on the same people checks as everything else)."""
    return rebuild()


CAMPAIGN_KEYS = ("utm_source", "ref", "source")


def _campaign(uri):
    """utm_source / ref / source from a landing URL, for links that carry no Referer (apps, emails)."""
    if "?" not in uri:
        return None
    try:
        qs = parse_qs(uri.split("?", 1)[1])
    except ValueError:
        return None
    for k in CAMPAIGN_KEYS:
        v = (qs.get(k) or [""])[0].strip().lower()
        if v and re.fullmatch(r"[\w.\- ]{1,40}", v):
            return "%s (%s)" % (v, k)
    return None


def _feedback_sink(a):
    fb = a["feedback"]
    answers = fb.get("answers") or {}
    ap, cp, xp = fb.get("answer_param", "a"), fb.get("comment_param", "t"), fb.get("extra_param")

    def sink(r, agg):
        if r["method"] != "POST" or r["status"] >= 400 or "?" not in r["uri"]:
            return
        if classify(r["ua"] or "", "/", r.get("al"), r.get("sfm"), r["ip"])[0] != "human":
            return
        try:
            q = {k: v[0] for k, v in parse_qs(r["uri"].split("?", 1)[1]).items()}
        except ValueError:
            return
        ans = q.get(ap, "")
        if ans not in answers:
            return
        day = config.local_day(r["ts"])
        db.conn().execute(
            "INSERT INTO feedback(app,ts,day,v,answer,extra,comment) VALUES(?,?,?,?,?,?,?)",
            (a["id"], int(r["ts"]), day, agg.person(a["id"], day, r), ans,
             (q.get(xp) or "")[:40] if xp else "", (q.get(cp) or "").strip()[:1000]),
        )
    return sink


def run_once():
    n = tail(config.NGINX_JSON_LOG, "json")
    for a in config.apps():
        lg = a.get("log")
        if lg and lg.get("path"):
            n += tail(lg["path"], lg.get("format", "combined"), fixed_app=a["id"])
        fb = a.get("feedback")
        if fb and fb.get("log"):
            n += tail(fb["log"], fb.get("format", "combined"), fixed_app=a["id"], sink=_feedback_sink(a))
    return n


def record_event(app, name, path):
    """A client-side event from the optional tracker (t.js): clicks and custom events."""
    import time
    agg = Agg()
    day = config.local_day(time.time())
    agg.top[(app, day, "event", name[:80])] += 1
    if path:
        agg.top[(app, day, "click", name[:60] + " · " + path[:100])] += 1
    agg.flush()
