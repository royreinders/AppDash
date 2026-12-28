# AppDash

A small monitor for this server and the Docker apps on it, at **https://dash.rndrs.com** (admin login).

- **Server:** CPU, load, memory, swap, disk, network, nginx connections and requests per minute.
- **Apps:** health check every minute (up/down, latency, uptime %), their containers' CPU and memory,
  and web statistics: visitors, page views, requests, 4xx/5xx, p95 response time, top pages,
  referrers, countries, browsers, OS, devices and 404s.
- **Containers:** every container on the host with its state, CPU and memory.
- **Clicks (optional):** a cookie-free script (`/t.js`) that records outbound links, clicks on
  `[data-track]` elements and `appdash("event")` calls. Nothing is added to an app unless you add it.

Python standard library only, SQLite storage, hand-drawn SVG charts. No CDNs, no third-party scripts.
About 10 MB of RAM.

## How it works

```
nginx (host) ── every server block without its own access_log ──> /var/log/nginx/appdash.log (JSON)
             ── stub_status on 127.0.0.1:8091
             ── dash.rndrs.com ──> 127.0.0.1:3030  appdash-app-1   (host network, uid 10003, read-only)
                                                        │  reads logs (group adm), /proc
                                                        └─> 127.0.0.1:2375  appdash-dockerproxy-1
                                                              (GET /containers only, socket mounted ro)
```

- Apps that keep their own nginx `access_log` (Posturaly) are read from that file instead
  (`"log"` in `config/apps.json`, nginx `combined` format: no timings or countries there).
- Traffic is split three ways: **people**, **crawlers** (user agent names a bot or tool) and **suspicious**
  (vulnerability probes, no user agent, browser versions years out of date, or a browser user agent without
  the `Accept-Language` / `Sec-Fetch-Mode` headers every real browser sends). Visitors and page views count
  people only; requests count everything. Rules live in `classify()` in `appdash/weblogs.py`; when they
  change, bump `SCHEMA_VERSION` in `db.py` and the stats are recounted from the logs on disk at startup.
- Visitors = distinct `sha256(daily salt + app + user agent + IP)` per day. Salts older than a day are
  deleted, so visitors cannot be followed across days; IPs and user agents are never stored.
- Retention: host samples 31 days, container samples 14 days, hourly traffic 400 days, top lists 95 days.

## Layout (`/opt/appdash`, a checkout of this repo)

| Path | What |
|---|---|
| `appdash/` | the app (server, collectors, API, static front end) |
| `config/apps.json` | the apps to track: hosts, Compose project, health URL. Changes apply within a minute. |
| `compose.yaml`, `Dockerfile` | the two containers |
| `deploy/nginx/` | `http.conf` (JSON log + stub_status), `site.conf` (dash.rndrs.com), `bootstrap.conf` (first certificate) |
| `deploy.sh` | the single deploy entry point (idempotent) |
| `bin/appdash-passwd` | set the admin password |
| `appdash.env` | secrets, root-only, not in git (see `appdash.env.example`) |
| `data/` | SQLite database, not in git |
| `acme/` | certbot webroot |

The system only gets pointers: `/etc/nginx/conf.d/appdash.conf` (includes from `deploy/nginx/`) and
the Let's Encrypt certificate for dash.rndrs.com (certbot webroot, reloads nginx on renewal).

## Operations

```sh
cd /opt/appdash
git pull && sudo ./deploy.sh              # deploy / update
sudo bin/appdash-passwd                   # change the admin password (signs everyone out)
sudo bin/appdash-passwd --random          # generate one and print it
docker compose ps | logs -f app | restart
```

An app can also expose its own anonymous daily counters (`"stats"` in `config/apps.json`, Posturaly's
`/api/admin/stats` format, read with a Bearer token that `deploy.sh` copies from the app's env file).
For Posturaly this adds an **Engagement** section: monitoring sessions, minutes monitored, session
lengths and returning users.

To track a new app, add it to `config/apps.json` (`id`, `name`, `hosts`, `compose`, `health`).
Traffic for its hostnames is picked up automatically if its nginx server block has no `access_log` of its own.

To see whether people actually use an app, give it an `"actions"` list: requests that only happen
when someone uses it, such as `{"label": "Created a design", "method": "POST", "path": "^/api/designs$", "key": true}`
(`path` is a regex on the path without the query; `key` marks actions that count as "used it").
The **Usage** section on the app's page shows people and times per action, people using the app per
day, and where visits came from: referring sites, plus `?utm_source=`, `?ref=` or `?source=` on the
landing URL. Changing the list recounts it over the logs already read.

An app with a feedback button that nginx logs (Pixisort's "Did Pixisort help?", `POST /feedback?a=yes|no&n=…&t=…`)
can name that log under `"feedback"`: the Usage section then shows the answers (last one per person per day),
the extra field (photos sorted) and the comments. Crawlers and scripts are left out.

To record clicks in an app, add the snippet shown on its page in the dashboard and allow
`https://dash.rndrs.com` in that app's CSP (`script-src` and `connect-src`).
