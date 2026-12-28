"""JSON endpoints behind the admin login."""
import json
import os
import time
import urllib.request
from datetime import datetime, timedelta

from . import collector, config, db, weblogs

RANGES = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
SYS_STEP = {"24h": 300, "7d": 1800, "30d": 7200}
RT_EDGES_MS = [50, 100, 250, 500, 1000, 2500, None]


def _range(r):
    r = r if r in RANGES else "24h"
    return r, int(time.time()) - RANGES[r]


def _days(since):
    """Local days from since until today, oldest first."""
    start = datetime.fromtimestamp(since, config.TZ).date()
    today = datetime.now(config.TZ).date()
    out = []
    while start <= today:
        out.append(start.strftime("%Y-%m-%d"))
        start += timedelta(days=1)
    return out


def _p95(row):
    n = sum(row["rt_b%d" % i] or 0 for i in range(7))
    if not n:
        return None
    cum = 0
    for i in range(7):
        cum += row["rt_b%d" % i] or 0
        if cum >= 0.95 * n:
            return RT_EDGES_MS[i] if RT_EDGES_MS[i] else 5000
    return None


def server(rng):
    rng, since = _range(rng)
    step = SYS_STEP[rng]
    rows = db.q(
        "SELECT (ts/?)*? AS t, AVG(cpu) cpu, AVG(load1) load1, AVG(mem_used) mem, AVG(swap_used) swap, "
        "AVG(net_rx) rx, AVG(net_tx) tx, AVG(ngx_active) conns, AVG(ngx_rps) rps, MAX(cpu) cpu_max "
        "FROM sys WHERE ts>=? GROUP BY t ORDER BY t", (step, step, since))
    last = db.one("SELECT * FROM sys ORDER BY ts DESC LIMIT 1")
    rpm = db.q("SELECT ts, SUM(requests) r FROM minute WHERE ts>=? GROUP BY ts ORDER BY ts",
               (int(time.time()) - 3600,))
    return {
        "range": rng, "step": step,
        "now": dict(last) if last else None,
        "uptime": collector.uptime_seconds(),
        "ncpu": _ncpu(),
        "series": [dict(r) for r in rows],
        "rpm": [dict(r) for r in rpm],
    }


def _ncpu():
    try:
        with open(config.PROC + "/stat") as f:
            return sum(1 for line in f if line.startswith("cpu") and line[3].isdigit())
    except OSError:
        return None


def _latest_container_stats():
    rows = db.q("SELECT c.* FROM csamp c JOIN (SELECT name, MAX(ts) ts FROM csamp GROUP BY name) m "
                "ON c.name=m.name AND c.ts=m.ts WHERE c.ts > ?", (int(time.time()) - 600,))
    return {r["name"]: dict(r) for r in rows}


def containers():
    try:
        cs = collector.list_containers()
        err = None
    except Exception as e:
        cs, err = [], str(e)
    stats = _latest_container_stats()
    for c in cs:
        s = stats.get(c["name"])
        c["cpu"] = s["cpu"] if s else None
        c["mem"] = s["mem"] if s else None
        c["mem_limit"] = s["mem_limit"] if s else None
    return cs, err


def _traffic_totals(app_ids, since):
    out = {a: {"requests": 0, "pageviews": 0, "bots": 0, "susp": 0, "pv_bot": 0, "pv_susp": 0,
               "s4": 0, "s5": 0, "bytes": 0, "visitors": 0,
               "p95": None, "rt_avg": None} for a in app_ids}
    rows = db.q("SELECT app, SUM(requests) requests, SUM(pageviews) pageviews, SUM(bots) bots, SUM(susp) susp, "
                "SUM(pv_bot) pv_bot, SUM(pv_susp) pv_susp, SUM(s4) s4, "
                "SUM(s5) s5, SUM(bytes) bytes, SUM(rt_sum) rt_sum, SUM(rt_n) rt_n, "
                + ",".join("SUM(rt_b%d) rt_b%d" % (i, i) for i in range(7)) +
                " FROM hourly WHERE hour>=? GROUP BY app", (since // 3600 * 3600,))
    for r in rows:
        if r["app"] not in out:
            continue
        o = out[r["app"]]
        for k in ("requests", "pageviews", "bots", "susp", "pv_bot", "pv_susp", "s4", "s5", "bytes"):
            o[k] = r[k] or 0
        o["p95"] = _p95(r)
        o["rt_avg"] = round(1000 * r["rt_sum"] / r["rt_n"]) if r["rt_n"] else None
    first_day = config.local_day(since)
    for r in db.q("SELECT app, COUNT(*) n FROM visitors WHERE day>=? AND hour>=? GROUP BY app",
                  (first_day, since // 3600 * 3600)):
        if r["app"] in out:
            out[r["app"]]["visitors"] = r["n"]
    return out


def _usage(apps, since):
    """Per app: each of its actions (people, times), people who did a key action, visits via a link."""
    first_day, hour0 = config.local_day(since), since // 3600 * 3600
    out = {}
    for a in apps:
        acts = a.get("actions") or []
        people = {r["label"]: r["n"] for r in db.q(
            "SELECT label, COUNT(*) n FROM actions WHERE app=? AND day>=? AND hour>=? GROUP BY label",
            (a["id"], first_day, hour0))}
        times = {r["k"]: r["n"] for r in db.q(
            "SELECT k, SUM(n) n FROM daily_top WHERE app=? AND kind='action' AND day>=? GROUP BY k",
            (a["id"], first_day))}
        keys = [x["label"] for x in acts if x.get("key")]
        used = 0
        if keys:
            used = db.one(
                "SELECT COUNT(DISTINCT day || v) n FROM actions WHERE app=? AND day>=? AND hour>=? AND label IN (%s)"
                % ",".join("?" * len(keys)), (a["id"], first_day, hour0, *keys))["n"]
        referred = db.one("SELECT COALESCE(SUM(n),0) n FROM daily_top WHERE app=? AND kind='ref' AND day>=?",
                          (a["id"], first_day))["n"]
        out[a["id"]] = {
            "configured": bool(acts), "used": used, "referred": referred,
            "actions": [{"label": x["label"], "key": bool(x.get("key")), "note": x.get("note", ""),
                         "people": people.get(x["label"], 0), "times": times.get(x["label"], 0)} for x in acts],
        }
    return out


def _used_series(a, rng, since, start):
    """People who did a key action, per hour (24h) or per local day."""
    keys = [x["label"] for x in a.get("actions") or [] if x.get("key")]
    if not keys:
        return {}
    marks = ",".join("?" * len(keys))
    if rng == "24h":
        rows = db.q("SELECT hour b, COUNT(DISTINCT v) n FROM actions WHERE app=? AND hour>=? AND label IN (%s) "
                    "GROUP BY hour" % marks, (a["id"], start, *keys))
    else:
        rows = db.q("SELECT day b, COUNT(DISTINCT v) n FROM actions WHERE app=? AND day>=? AND label IN (%s) "
                    "GROUP BY day" % marks, (a["id"], config.local_day(since), *keys))
    return {r["b"]: r["n"] for r in rows}


def _feedback(a, since):
    """Answers from the app's feedback button: tally (last answer per person per day), extras, comments."""
    fb = a.get("feedback")
    if not fb:
        return None
    labels = fb.get("answers") or {}
    last = ("SELECT f.* FROM feedback f WHERE f.app=? AND f.ts>=? AND f.rowid = (SELECT g.rowid FROM feedback g "
            "WHERE g.app=f.app AND g.day=f.day AND g.v=f.v ORDER BY g.ts DESC, g.rowid DESC LIMIT 1)")
    rows = db.q(last, (a["id"], since))
    tally = {k: 0 for k in labels}
    extra = {}
    for r in rows:
        tally[r["answer"]] = tally.get(r["answer"], 0) + 1
        if r["extra"]:
            extra[r["extra"]] = extra.get(r["extra"], 0) + 1
    comments = [dict(ts=r["ts"], answer=labels.get(r["answer"], r["answer"]), extra=r["extra"], comment=r["comment"])
                for r in db.q("SELECT ts, answer, extra, comment FROM feedback WHERE app=? AND ts>=? AND comment!='' "
                              "ORDER BY ts DESC LIMIT 100", (a["id"], since))]
    return {
        "question": fb.get("question", "Feedback"), "extra_label": fb.get("extra_label", ""),
        "people": len(rows),
        "answers": [{"k": k, "label": labels.get(k, k), "n": n} for k, n in tally.items()],
        "extra": sorted(({"k": k, "n": n} for k, n in extra.items()), key=lambda x: -x["n"]),
        "comments": comments,
    }


def _health_summary(since):
    res = {}
    for r in db.q("SELECT app, AVG(ok) up, AVG(ms) ms, COUNT(*) n FROM health WHERE ts>=? GROUP BY app", (since,)):
        res[r["app"]] = {"uptime": r["up"], "avg_ms": r["ms"], "checks": r["n"]}
    for r in db.q("SELECT h.* FROM health h JOIN (SELECT app, MAX(ts) ts FROM health GROUP BY app) m "
                  "ON h.app=m.app AND h.ts=m.ts"):
        res.setdefault(r["app"], {})["last"] = dict(r)
    return res


def _spark(app_ids, since):
    """Page views per hour (24 points) for each app's card."""
    start = int(time.time()) // 3600 * 3600 - 23 * 3600
    out = {a: [0] * 24 for a in app_ids}
    for r in db.q("SELECT app, hour, pageviews, requests FROM hourly WHERE hour>=?", (start,)):
        if r["app"] in out:
            i = (r["hour"] - start) // 3600
            if 0 <= i < 24:
                out[r["app"]][i] = r["pageviews"]
    return out


def overview(rng):
    rng, since = _range(rng)
    apps = config.apps()
    ids = [a["id"] for a in apps] + [weblogs.OTHER]
    totals = _traffic_totals(ids, since)
    health = _health_summary(since)
    spark = _spark(ids, since)
    cs, derr = containers()
    usage = _usage(apps, since)
    out_apps = []
    for a in apps:
        mine = [c for c in cs if a.get("compose") and c["project"] == a["compose"]]
        out_apps.append({
            "id": a["id"], "name": a["name"], "url": a["url"], "hosts": a["hosts"], "slot": a["slot"],
            "description": a.get("description", ""),
            "health": health.get(a["id"]), "has_health": bool(a.get("health")),
            "traffic": totals[a["id"]], "spark": spark[a["id"]], "containers": mine,
            "usage": usage[a["id"]],
            "feedback": _feedback(a, since),
        })
    known = {a.get("compose") for a in apps}
    errs = collector.errors()
    if derr:
        errs["docker"] = derr
    return {
        "range": rng, "generated": int(time.time()), "tz": str(config.TZ),
        "server": server(rng), "apps": out_apps,
        "other": totals[weblogs.OTHER],
        "containers": cs,
        "unassigned": [c for c in cs if c["project"] not in known],
        "errors": errs,
    }


def app_detail(app_id, rng):
    rng, since = _range(rng)
    a = next((x for x in config.apps() if x["id"] == app_id), None)
    if not a:
        return None
    now = int(time.time())
    if rng == "24h":
        start = now // 3600 * 3600 - 23 * 3600
        rows = db.q("SELECT * FROM hourly WHERE app=? AND hour>=? ORDER BY hour", (app_id, start))
        by = {r["hour"]: r for r in rows}
        vis = {r["hour"]: r["n"] for r in db.q(
            "SELECT hour, COUNT(*) n FROM visitors WHERE app=? AND hour>=? GROUP BY hour", (app_id, start))}
        buckets = []
        for i in range(24):
            h = start + i * 3600
            r = by.get(h)
            buckets.append(_bucket(h, r, vis.get(h, 0)))
        unit = "hour"
    else:
        days = _days(since)
        rows = db.q("SELECT * FROM hourly WHERE app=? AND hour>=? ORDER BY hour", (app_id, since // 3600 * 3600))
        agg = {d: None for d in days}
        for r in rows:
            d = config.local_day(r["hour"])
            if d not in agg:
                continue
            if agg[d] is None:
                agg[d] = {k: 0 for k in r.keys() if k not in ("app", "hour")}
            for k in agg[d]:
                agg[d][k] += r[k] or 0
        vis = {r["day"]: r["n"] for r in db.q(
            "SELECT day, COUNT(*) n FROM visitors WHERE app=? AND day>=? GROUP BY day", (app_id, days[0]))}
        buckets = [_bucket(d, agg[d], vis.get(d, 0)) for d in days]
        unit = "day"
        start = None
    used = _used_series(a, rng, since, start)
    for bk in buckets:
        bk["used"] = used.get(bk["t"], 0)

    first_day = config.local_day(since)
    tops = {}
    for kind in ("path", "ref", "country", "browser", "os", "device", "notfound", "event", "click", "bot", "suspect"):
        tops[kind] = [dict(r) for r in db.q(
            "SELECT k, SUM(n) n FROM daily_top WHERE app=? AND kind=? AND day>=? GROUP BY k ORDER BY n DESC LIMIT 12",
            (app_id, kind, first_day))]

    hstep = SYS_STEP[rng]
    hs = db.q("SELECT (ts/?)*? t, AVG(ms) ms, MIN(ok) ok FROM health WHERE app=? AND ts>=? GROUP BY t ORDER BY t",
              (hstep, hstep, app_id, since))
    incidents = [dict(r) for r in db.q(
        "SELECT ts, code, err, ms FROM health WHERE app=? AND ok=0 AND ts>=? ORDER BY ts DESC LIMIT 20", (app_id, since))]
    cstep = max(SYS_STEP[rng], 60)
    cser = []
    if a.get("compose"):
        cser = [dict(r) for r in db.q(
            "SELECT name, (ts/?)*? t, AVG(cpu) cpu, AVG(mem) mem, MAX(mem_limit) mem_limit FROM csamp "
            "WHERE project=? AND ts>=? GROUP BY name, t ORDER BY t", (cstep, cstep, a["compose"], since))]
    totals = _traffic_totals([app_id], since)[app_id]
    cs, _ = containers()
    return {
        "range": rng, "unit": unit, "tz": str(config.TZ),
        "app": {k: a.get(k) for k in ("id", "name", "url", "hosts", "slot", "compose", "health", "description")},
        "totals": totals, "buckets": buckets, "tops": tops,
        "health": {"series": [dict(r) for r in hs], "incidents": incidents,
                   "summary": _health_summary(since).get(app_id)},
        "containers": [c for c in cs if a.get("compose") and c["project"] == a["compose"]],
        "container_series": cser,
        "snippet": '<script defer src="%s/t.js" data-app="%s"></script>' % (config.PUBLIC_URL, app_id),
        "inapp": _inapp(a, rng),
        "usage": _usage([a], since)[app_id],
        "feedback": _feedback(a, since),
    }


_inapp_cache = {}


def _inapp(a, rng):
    """The app's own anonymous counters (e.g. Posturaly's session lengths), if it exposes them."""
    st = a.get("stats")
    if not st or not st.get("url"):
        return None
    days = {"24h": 1, "7d": 7, "30d": 30}[rng]
    key = (a["id"], days)
    hit = _inapp_cache.get(key)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    token = os.environ.get(st.get("token_env", ""), "")
    if not token:
        return {"error": "No token: set %s in appdash.env (deploy.sh copies it)" % st.get("token_env")}
    try:
        req = urllib.request.Request("%s?days=%d" % (st["url"], days),
                                     headers={"Authorization": "Bearer " + token, "User-Agent": "AppDash/1"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"error": "The app answered HTTP %d" % e.code}
    except Exception as e:
        return {"error": str(getattr(e, "reason", e))[:200]}
    totals = {}
    for d in data.get("days", []):
        for k, v in d["counts"].items():
            totals[k] = totals.get(k, 0) + (v or 0)
    out = {"days": data.get("days", []), "totals": totals, "allTime": data.get("allTime", {})}
    _inapp_cache[key] = (time.time(), out)
    return out


def _bucket(key, r, visitors):
    if r is None:
        return {"t": key, "requests": 0, "pageviews": 0, "visitors": visitors, "s4": 0, "s5": 0, "bots": 0,
                "susp": 0, "pv_bot": 0, "pv_susp": 0, "bytes": 0, "p95": None}
    return {"t": key, "requests": r["requests"], "pageviews": r["pageviews"], "visitors": visitors,
            "s4": r["s4"], "s5": r["s5"], "bots": r["bots"], "susp": r["susp"] or 0, "pv_bot": r["pv_bot"] or 0,
            "pv_susp": r["pv_susp"] or 0, "bytes": r["bytes"], "p95": _p95(r)}
