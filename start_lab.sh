#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Clean up any stale process so we never run two tunnels / two apps.
pkill -f "[c]loudflared tunnel" 2>/dev/null || true
pkill -f "[p]ython3 app.py" 2>/dev/null || true
sleep 1

if [ ! -f lab.db ]; then
  python3 seed.py
fi

setsid python3 app.py > /tmp/loginlab.log 2>&1 < /dev/null &
sleep 2
if ! curl -sf -m 5 http://localhost:5000/health >/dev/null; then
  echo "ERROR: Flask app did not start. See /tmp/loginlab.log"
  exit 1
fi

if [ ! -x ./bin/cloudflared ]; then
  echo "cloudflared not found; downloading it..."
  ./bin/get_cloudflared.sh
fi

: > /tmp/cloudflared.log
setsid ./bin/cloudflared tunnel --url http://localhost:5000 \
  --no-autoupdate --protocol http2 \
  > /tmp/cloudflared.log 2>&1 < /dev/null &

url=""
for _ in $(seq 1 40); do
  url=$(grep -Eo "https://[a-z0-9-]+\.trycloudflare\.com" /tmp/cloudflared.log | head -1 || true)
  [ -n "$url" ] && break
  sleep 1
done

if [ -z "$url" ]; then
  echo "ERROR: no tunnel URL. See /tmp/cloudflared.log"
  exit 1
fi

code=""
for _ in $(seq 1 30); do
  code=$(curl -s -o /dev/null -m 5 -w "%{http_code}" "$url/health" || true)
  [ "$code" = "200" ] && break
  sleep 2
done

echo "Local:  http://localhost:5000/"
echo "Public: $url"
echo "Health: $code"

if [ "$code" != "200" ]; then
  echo "WARNING: public health check returned '$code'. Wait a few seconds and retry, or see /tmp/cloudflared.log"
fi
