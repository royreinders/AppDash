"""Settings from the environment and the app registry (config/apps.json)."""
import json
import os
from datetime import datetime, timezone

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo(os.environ.get("APPDASH_TZ", "Europe/Amsterdam"))
except Exception:  # pragma: no cover - tzdata missing
    TZ = timezone.utc

APPS_FILE = os.environ.get("APPDASH_APPS", "/config/apps.json")
LISTEN = os.environ.get("APPDASH_LISTEN", "127.0.0.1")
PORT = int(os.environ.get("APPDASH_PORT", "3030"))
PUBLIC_URL = os.environ.get("APPDASH_PUBLIC_URL", "https://dash.rndrs.com").rstrip("/")
DOCKER_URL = os.environ.get("APPDASH_DOCKER_URL", "http://127.0.0.1:2375")
NGINX_STATUS_URL = os.environ.get("APPDASH_NGINX_STATUS", "http://127.0.0.1:8091/nginx_status")
NGINX_JSON_LOG = os.environ.get("APPDASH_NGINX_LOG", "/var/log/nginx/appdash.log")
PROC = os.environ.get("APPDASH_PROC", "/proc")
DISK_PATH = os.environ.get("APPDASH_DISK_PATH", "/")  # any path on the host's root filesystem
SYS_INTERVAL = int(os.environ.get("APPDASH_SYS_INTERVAL", "30"))
CONTAINER_INTERVAL = int(os.environ.get("APPDASH_CONTAINER_INTERVAL", "60"))
HEALTH_INTERVAL = int(os.environ.get("APPDASH_HEALTH_INTERVAL", "60"))

ADMIN_USER = os.environ.get("APPDASH_ADMIN_USER", "admin")
ADMIN_HASH = os.environ.get("APPDASH_ADMIN_PASSWORD_HASH", "")
SECRET = os.environ.get("APPDASH_SECRET", "")
SESSION_HOURS = int(os.environ.get("APPDASH_SESSION_HOURS", "12"))

_apps_cache = {"mtime": None, "apps": []}


def apps():
    """The registry, re-read when the file changes (no restart needed)."""
    try:
        m = os.stat(APPS_FILE).st_mtime
    except OSError:
        return _apps_cache["apps"]
    if m != _apps_cache["mtime"]:
        with open(APPS_FILE) as f:
            data = json.load(f)
        lst = data["apps"] if isinstance(data, dict) else data
        for i, a in enumerate(lst):
            a.setdefault("hosts", [])
            a.setdefault("compose", None)
            a.setdefault("health", None)
            a.setdefault("url", ("https://" + a["hosts"][0]) if a["hosts"] else None)
            a.setdefault("log", None)
            a["slot"] = i
        _apps_cache.update(mtime=m, apps=lst)
    return _apps_cache["apps"]


def app_for_host(host):
    host = (host or "").lower().split(":")[0]
    for a in apps():
        if host in a["hosts"]:
            return a["id"]
    return None


def local_day(ts):
    return datetime.fromtimestamp(ts, TZ).strftime("%Y-%m-%d")
