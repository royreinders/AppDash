"""Background samplers: host metrics, nginx, containers, health checks, log tailing, retention."""
import json
import os
import threading
import time
import traceback
import urllib.request

from . import config, db, weblogs

_state = {"cpu": None, "net": None, "ngx": None, "cstats": {}, "containers": [], "containers_ts": 0,
          "errors": {}}
_lock = threading.Lock()


# ── host ──────────────────────────────────────────────────────────────────────

def _cpu_times():
    with open(os.path.join(config.PROC, "stat")) as f:
        parts = f.readline().split()[1:]
    v = [int(x) for x in parts[:8]]
    idle = v[3] + v[4]
    return sum(v), idle


def _meminfo():
    m = {}
    with open(os.path.join(config.PROC, "meminfo")) as f:
        for line in f:
            k, rest = line.split(":", 1)
            m[k] = int(rest.split()[0]) * 1024
    return m


def _net_bytes():
    rx = tx = 0
    with open(os.path.join(config.PROC, "net/dev")) as f:
        for line in f.readlines()[2:]:
            name, data = line.split(":", 1)
            name = name.strip()
            if name == "lo" or name.startswith(("veth", "docker", "br-")):
                continue
            d = data.split()
            rx += int(d[0])
            tx += int(d[8])
    return rx, tx


def _nginx_status():
    try:
        with urllib.request.urlopen(config.NGINX_STATUS_URL, timeout=3) as r:
            txt = r.read().decode()
    except Exception:
        return None, None
    lines = txt.splitlines()
    active = int(lines[0].split(":")[1])
    total_reqs = int(lines[2].split()[2])
    return active, total_reqs


def uptime_seconds():
    try:
        with open(os.path.join(config.PROC, "uptime")) as f:
            return float(f.read().split()[0])
    except OSError:
        return None


def sample_sys():
    now = time.time()
    tot, idle = _cpu_times()
    cpu = None
    if _state["cpu"]:
        dt, di = tot - _state["cpu"][0], idle - _state["cpu"][1]
        cpu = round(100.0 * (dt - di) / dt, 1) if dt > 0 else 0.0
    _state["cpu"] = (tot, idle)

    m = _meminfo()
    mem_total = m["MemTotal"]
    mem_used = mem_total - m.get("MemAvailable", m["MemFree"])
    swap_total = m.get("SwapTotal", 0)
    swap_used = swap_total - m.get("SwapFree", 0)
    with open(os.path.join(config.PROC, "loadavg")) as f:
        l1, l5, l15 = (float(x) for x in f.read().split()[:3])
    sv = os.statvfs(config.DISK_PATH)
    disk_total = sv.f_blocks * sv.f_frsize
    disk_used = disk_total - sv.f_bfree * sv.f_frsize

    rx, tx = _net_bytes()
    net_rx = net_tx = None
    if _state["net"]:
        t0, rx0, tx0 = _state["net"]
        dt = now - t0
        if dt > 0:
            net_rx, net_tx = max(0, (rx - rx0) / dt), max(0, (tx - tx0) / dt)
    _state["net"] = (now, rx, tx)

    active, reqs = _nginx_status()
    rps = None
    if reqs is not None and _state["ngx"]:
        t0, r0 = _state["ngx"]
        if now > t0 and reqs >= r0:
            rps = round((reqs - r0) / (now - t0), 3)
    _state["ngx"] = (now, reqs) if reqs is not None else None

    if cpu is None:  # first sample only primes the counters
        return
    db.conn().execute(
        "INSERT OR REPLACE INTO sys VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (int(now), cpu, l1, l5, l15, mem_used, mem_total, swap_used, swap_total, disk_used, disk_total,
         net_rx, net_tx, active, rps),
    )


# ── docker (through the read-only socket proxy) ──────────────────────────────

def docker_get(path, timeout=10):
    with urllib.request.urlopen(config.DOCKER_URL + path, timeout=timeout) as r:
        return json.loads(r.read())


def list_containers():
    """Cached for a few seconds; the dashboard and the sampler both use it."""
    if time.time() - _state["containers_ts"] < 5:
        return _state["containers"]
    out = []
    for c in docker_get("/containers/json?all=1"):
        labels = c.get("Labels") or {}
        out.append({
            "id": c["Id"][:12],
            "name": (c.get("Names") or ["/?"])[0].lstrip("/"),
            "image": c.get("Image", ""),
            "state": c.get("State", ""),
            "status": c.get("Status", ""),
            "created": c.get("Created"),
            "project": labels.get("com.docker.compose.project"),
            "service": labels.get("com.docker.compose.service"),
            "ports": sorted({"%s:%s→%s" % (p.get("IP", ""), p.get("PublicPort"), p.get("PrivatePort"))
                             for p in c.get("Ports", []) if p.get("PublicPort")}),
        })
    _state["containers"] = out
    _state["containers_ts"] = time.time()
    return out


def sample_containers():
    now = int(time.time())
    rows = []
    for c in list_containers():
        if c["state"] != "running":
            continue
        try:
            s = docker_get("/containers/%s/stats?stream=false&one-shot=true" % c["id"], timeout=15)
        except Exception:
            continue
        cpu_total = s["cpu_stats"]["cpu_usage"]["total_usage"]
        sys_total = s["cpu_stats"].get("system_cpu_usage", 0)
        ncpu = s["cpu_stats"].get("online_cpus") or 1
        prev = _state["cstats"].get(c["id"])
        cpu = None
        if prev and sys_total > prev[1]:
            cpu = round(100.0 * (cpu_total - prev[0]) / (sys_total - prev[1]) * ncpu, 2)
        mem_stats = s.get("memory_stats", {})
        mem = mem_stats.get("usage", 0) - (mem_stats.get("stats", {}) or {}).get("inactive_file", 0)
        nets = s.get("networks") or {}
        rx = sum(n.get("rx_bytes", 0) for n in nets.values())
        tx = sum(n.get("tx_bytes", 0) for n in nets.values())
        net_rx = net_tx = None
        if prev and now > prev[2]:
            net_rx = max(0, (rx - prev[3]) / (now - prev[2]))
            net_tx = max(0, (tx - prev[4]) / (now - prev[2]))
        _state["cstats"][c["id"]] = (cpu_total, sys_total, now, rx, tx)
        if cpu is not None:
            rows.append((now, c["name"], c["project"], cpu, mem, mem_stats.get("limit"), net_rx, net_tx))
    if rows:
        db.conn().executemany("INSERT OR REPLACE INTO csamp VALUES(?,?,?,?,?,?,?,?)", rows)


# ── health checks ─────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def check_health():
    now = int(time.time())
    rows = []
    for a in config.apps():
        url = a.get("health")
        if not url:
            continue
        t0 = time.monotonic()
        code, err = None, None
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "AppDash-health/1"})
            with _opener.open(req, timeout=8) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        except Exception as e:  # connection refused, timeout, ...
            err = str(getattr(e, "reason", e))[:200]
        ms = int((time.monotonic() - t0) * 1000)
        ok = 1 if code is not None and code < 400 else 0
        rows.append((now, a["id"], ok, ms, code, err))
    if rows:
        db.conn().executemany("INSERT OR REPLACE INTO health VALUES(?,?,?,?,?,?)", rows)


# ── retention ─────────────────────────────────────────────────────────────────

def purge():
    now = int(time.time())
    c = db.conn()
    c.execute("DELETE FROM sys WHERE ts < ?", (now - 31 * 86400,))
    c.execute("DELETE FROM csamp WHERE ts < ?", (now - 14 * 86400,))
    c.execute("DELETE FROM health WHERE ts < ?", (now - 31 * 86400,))
    c.execute("DELETE FROM minute WHERE ts < ?", (now - 3 * 86400,))
    c.execute("DELETE FROM hourly WHERE hour < ?", (now - 400 * 86400,))
    old_day = config.local_day(now - 95 * 86400)
    c.execute("DELETE FROM daily_top WHERE day < ?", (old_day,))
    c.execute("DELETE FROM visitors WHERE day < ?", (old_day,))
    c.execute("DELETE FROM actions WHERE day < ?", (old_day,))
    c.execute("DELETE FROM feedback WHERE day < ?", (old_day,))
    # Yesterday's salt is kept for late log lines; older ones are destroyed.
    c.execute("DELETE FROM salts WHERE day < ?", (config.local_day(now - 86400),))


# ── loop ──────────────────────────────────────────────────────────────────────

def _guard(name, fn):
    try:
        fn()
        _state["errors"].pop(name, None)
    except Exception as e:
        _state["errors"][name] = "%s: %s" % (type(e).__name__, e)
        traceback.print_exc()


def errors():
    return dict(_state["errors"])


def _recount_actions():
    """An app's "actions" list changed: count them again over the log lines already read."""
    h = config.actions_hash()
    t0 = time.time()
    n = weblogs.recount_actions()
    db.kv_set("actions_hash", h)
    print("app actions recounted from %d log lines in %.1f s" % (n, time.time() - t0), flush=True)


def loop():
    if db.init():
        t0 = time.time()
        n = weblogs.rebuild()
        db.kv_set("schema_version", str(db.SCHEMA_VERSION))
        db.kv_set("actions_hash", config.actions_hash())
        print("traffic statistics rebuilt from %d log lines in %.1f s" % (n, time.time() - t0), flush=True)
    last = {"sys": 0, "c": 0, "h": 0, "logs": 0, "purge": 0}
    while True:
        now = time.time()
        if now - last["logs"] >= 10:
            last["logs"] = now
            if config.actions_hash() != db.kv_get("actions_hash"):
                _guard("actions", _recount_actions)
            _guard("logs", weblogs.run_once)
        if now - last["sys"] >= config.SYS_INTERVAL:
            last["sys"] = now
            _guard("system", sample_sys)
        if now - last["h"] >= config.HEALTH_INTERVAL:
            last["h"] = now
            threading.Thread(target=_guard, args=("health", check_health), daemon=True).start()
        if now - last["c"] >= config.CONTAINER_INTERVAL:
            last["c"] = now
            _guard("docker", sample_containers)
        if now - last["purge"] >= 3600:
            last["purge"] = now
            _guard("purge", purge)
        time.sleep(2)


def start():
    threading.Thread(target=loop, name="collector", daemon=True).start()
