#!/usr/bin/env bash
# AppDash deploy: run as root from /opt/appdash (a git checkout). Safe to re-run.
#   sudo /opt/appdash/deploy.sh
set -euo pipefail
cd "$(dirname "$0")"
DIR="$(pwd)"
DOMAIN=dash.rndrs.com
NGX=/etc/nginx/conf.d/appdash.conf

mkdir -p data acme
chown 10003:10003 data
chmod 750 data

# 1. Secrets (first run only).
FIRST=0
if [ ! -f appdash.env ]; then
  FIRST=1
  umask 077
  sed -e "s/^APPDASH_SECRET=.*/APPDASH_SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')/" \
      -e "/^APPDASH_ADMIN_PASSWORD_HASH=/d" appdash.env.example | grep -v '^# Set with' > appdash.env
  umask 022
fi
chmod 600 appdash.env

# Tokens for apps' own stats endpoints (config/apps.json "stats.token_from": "file:KEY"),
# copied from that app's env file so the token only has to exist in one place.
python3 - <<'PY'
import json, re
apps = json.load(open("config/apps.json"))["apps"]
env = open("appdash.env").read()
for a in apps:
    st = a.get("stats") or {}
    src, name = st.get("token_from"), st.get("token_env")
    if not (src and name):
        continue
    path, key = src.rsplit(":", 1)
    try:
        m = re.search(r"^%s=(.+)$" % re.escape(key), open(path).read(), re.M)
    except OSError:
        m = None
    if not m:
        print("note: no %s in %s yet; %s engagement stats stay off" % (key, path, a["id"]))
        continue
    line = "%s=%s" % (name, m.group(1).strip())
    env = re.sub(r"^%s=.*$" % re.escape(name), line, env, flags=re.M) if re.search(r"^%s=" % re.escape(name), env, re.M) else env.rstrip("\n") + "\n" + line + "\n"
open("appdash.env", "w").write(env)
PY

# 2. Image + containers.
docker compose build --pull app
if [ "$FIRST" = 1 ]; then
  docker compose up -d dockerproxy
  bin/appdash-passwd --random
fi
docker compose up -d --remove-orphans

# 3. nginx: http-level log + stub_status, then the site (bootstrap first while there is no certificate).
write_ngx() {
  {
    echo "# AppDash. All configuration lives in $DIR/deploy/nginx (installed by deploy.sh)."
    echo "include $DIR/deploy/nginx/http.conf;"
    echo "include $DIR/deploy/nginx/$1;"
  } > "$NGX"
  nginx -t
  systemctl reload nginx
}
if [ ! -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
  write_ngx bootstrap.conf
  certbot certonly --webroot -w "$DIR/acme" -d "$DOMAIN" --non-interactive --agree-tos \
    --key-type ecdsa --deploy-hook "systemctl reload nginx"
fi
write_ngx site.conf

# 4. Smoke test.
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:3030/healthz >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:3030/healthz >/dev/null && echo "AppDash is up: https://$DOMAIN"
