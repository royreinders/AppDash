"""SQLite storage. One connection per thread; WAL so the web threads read while the collector writes."""
import os
import sqlite3
import threading

DB_PATH = os.environ.get("APPDASH_DB", "/data/appdash.db")
_local = threading.local()

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- Host metrics, one row per sample (every ~30 s).
CREATE TABLE IF NOT EXISTS sys (
  ts INTEGER PRIMARY KEY,
  cpu REAL, load1 REAL, load5 REAL, load15 REAL,
  mem_used INTEGER, mem_total INTEGER, swap_used INTEGER, swap_total INTEGER,
  disk_used INTEGER, disk_total INTEGER,
  net_rx REAL, net_tx REAL,           -- bytes/s
  ngx_active INTEGER, ngx_rps REAL     -- nginx stub_status
);

-- Per-container metrics (every ~60 s).
CREATE TABLE IF NOT EXISTS csamp (
  ts INTEGER, name TEXT, project TEXT,
  cpu REAL, mem INTEGER, mem_limit INTEGER, net_rx REAL, net_tx REAL,
  PRIMARY KEY (name, ts)
);

-- HTTP health checks per app.
CREATE TABLE IF NOT EXISTS health (
  ts INTEGER, app TEXT, ok INTEGER, ms INTEGER, code INTEGER, err TEXT,
  PRIMARY KEY (app, ts)
);

-- Web traffic per app per UTC hour (hour = epoch seconds at the start of the hour).
CREATE TABLE IF NOT EXISTS hourly (
  app TEXT, hour INTEGER,
  -- pageviews counts humans only; bots = self-declared crawlers/tools, susp = suspicious traffic
  requests INTEGER DEFAULT 0, pageviews INTEGER DEFAULT 0, bots INTEGER DEFAULT 0,
  susp INTEGER DEFAULT 0, pv_bot INTEGER DEFAULT 0, pv_susp INTEGER DEFAULT 0,
  bytes INTEGER DEFAULT 0,
  s2 INTEGER DEFAULT 0, s3 INTEGER DEFAULT 0, s4 INTEGER DEFAULT 0, s5 INTEGER DEFAULT 0,
  rt_sum REAL DEFAULT 0, rt_n INTEGER DEFAULT 0,
  rt_b0 INTEGER DEFAULT 0, rt_b1 INTEGER DEFAULT 0, rt_b2 INTEGER DEFAULT 0, rt_b3 INTEGER DEFAULT 0,
  rt_b4 INTEGER DEFAULT 0, rt_b5 INTEGER DEFAULT 0, rt_b6 INTEGER DEFAULT 0,
  PRIMARY KEY (app, hour)
);

-- Requests per minute per app (short retention; drives the live load chart).
CREATE TABLE IF NOT EXISTS minute (
  app TEXT, ts INTEGER, requests INTEGER DEFAULT 0, pageviews INTEGER DEFAULT 0,
  PRIMARY KEY (app, ts)
);

-- Unique visitors: salted daily hash of IP + user agent. The salt changes every day and old
-- salts are deleted, so a visitor cannot be followed across days.
CREATE TABLE IF NOT EXISTS visitors (
  app TEXT, day TEXT, hour INTEGER, v TEXT,
  PRIMARY KEY (app, day, v)
);
CREATE TABLE IF NOT EXISTS salts (day TEXT PRIMARY KEY, salt TEXT);

-- Top-N style counters per local day:
-- kind = path | ref (referring site, or utm_source/ref/source from the URL) | action | country | browser | os | device | notfound | event | click | bot (crawler name) | suspect (reason)
CREATE TABLE IF NOT EXISTS daily_top (
  app TEXT, day TEXT, kind TEXT, k TEXT, n INTEGER DEFAULT 0,
  PRIMARY KEY (app, day, kind, k)
);

-- People who did one of an app's "actions" (apps.json), with the same salted daily hash as visitors.
-- How often each action happened is in daily_top (kind = action).
CREATE TABLE IF NOT EXISTS actions (
  app TEXT, day TEXT, hour INTEGER, label TEXT, v TEXT,
  PRIMARY KEY (app, day, label, v)
);

-- Answers from an app's feedback button (apps.json "feedback"), read from its own nginx log.
-- No IP address or user agent: v is the same salted daily hash as visitors (last answer per day wins).
CREATE TABLE IF NOT EXISTS feedback (
  app TEXT, ts INTEGER, day TEXT, v TEXT, answer TEXT, extra TEXT, comment TEXT
);
CREATE INDEX IF NOT EXISTS feedback_app_ts ON feedback(app, ts);

-- Where the log tailers are.
CREATE TABLE IF NOT EXISTS cursors (path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);

CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""


def conn() -> sqlite3.Connection:
    c = getattr(_local, "c", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=10000")
        _local.c = c
    return c


SCHEMA_VERSION = 3  # 3: this server, too-fast visitors, background fetches


def init():
    """Create tables; returns True when the traffic counting rules changed and stats need a rebuild."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = conn()
    c.executescript(SCHEMA)
    cols = {r["name"] for r in c.execute("PRAGMA table_info(hourly)")}
    for col in ("susp", "pv_bot", "pv_susp"):
        if col not in cols:
            c.execute("ALTER TABLE hourly ADD COLUMN %s INTEGER DEFAULT 0" % col)
    return int(kv_get("schema_version", "1")) < SCHEMA_VERSION


def q(sql, args=()):
    return conn().execute(sql, args).fetchall()


def one(sql, args=()):
    return conn().execute(sql, args).fetchone()


def kv_get(k, default=None):
    r = one("SELECT v FROM kv WHERE k=?", (k,))
    return r["v"] if r else default


def kv_set(k, v):
    conn().execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
